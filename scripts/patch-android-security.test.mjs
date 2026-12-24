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
      const filePaths1 = readFileSync(
        join(base, "app/src/main/res/xml/pigeon_file_paths.xml"),
        "utf8",
      );
      const mainActivity1 = readFileSync(join(javaDir, "MainActivity.kt"), "utf8");
      const bridge1 = readFileSync(join(javaDir, "PigeonKeystoreBridge.kt"), "utf8");
      const provider1 = readFileSync(join(javaDir, "PigeonUpdateFileProvider.kt"), "utf8");
      const proguard1 = readFileSync(join(base, "app/pigeon-keystore.pro"), "utf8");

      assert.match(manifest1, /android:allowBackup="false"/);
      assert.match(manifest1, /android:fullBackupContent="false"/);
      assert.match(
        manifest1,
        /android:dataExtractionRules="@xml\/pigeon_data_extraction_rules"/,
      );
      assert.doesNotMatch(manifest1, /android:allowBackup="true"/);
      assert.match(
        manifest1,
        /<uses-permission android:name="android\.permission\.REQUEST_INSTALL_PACKAGES" \/>/,
      );
      assert.match(manifest1, /android:windowSoftInputMode="adjustResize"/);
      assert.match(manifest1, /android:name="\.PigeonUpdateFileProvider"/);
      assert.match(manifest1, /android:authorities="\$\{applicationId\}\.updates\.fileprovider"/);
      assert.match(manifest1, /android:resource="@xml\/pigeon_file_paths"/);
      assert.match(filePaths1, /<cache-path name="updates" path="updates\/" \/>/);
      assert.match(provider1, /class PigeonUpdateFileProvider : FileProvider\(\)/);

      assert.match(mainActivity1, /ViewCompat\.setOnApplyWindowInsetsListener/);
      assert.match(mainActivity1, /WindowInsetsCompat\.Type\.ime\(\)/);
      assert.match(mainActivity1, /WindowInsetsCompat\.Type\.systemBars\(\)/);
      assert.match(mainActivity1, /maxOf\(systemBars\.bottom, ime\.bottom\)/);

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
      assert.match(bridge1, /fun installApk\(context: Context, apkPath: String\): Int/);
      assert.match(bridge1, /canRequestPackageInstalls\(\)/);
      assert.match(bridge1, /ACTION_MANAGE_UNKNOWN_APP_SOURCES/);
      assert.match(bridge1, /\.updates\.fileprovider/);
      assert.match(bridge1, /FileProvider\.getUriForFile/);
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
      assert.match(
        proguard1,
        /public static int installApk\(android\.content\.Context, java\.lang\.String\);/,
      );
      assert.match(
        proguard1,
        new RegExp(`-keep class ${pkg.replaceAll(".", "\\.")}\\.PigeonUpdateFileProvider \\{`),
      );

      // Second run must be byte-for-byte idempotent across all artifacts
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
      assert.equal(
        readFileSync(join(base, "app/src/main/res/xml/pigeon_file_paths.xml"), "utf8"),
        filePaths1,
      );
      assert.equal(readFileSync(join(javaDir, "MainActivity.kt"), "utf8"), mainActivity1);
      assert.equal(readFileSync(join(javaDir, "PigeonKeystoreBridge.kt"), "utf8"), bridge1);
      assert.equal(readFileSync(join(javaDir, "PigeonUpdateFileProvider.kt"), "utf8"), provider1);
      assert.equal(readFileSync(join(base, "app/pigeon-keystore.pro"), "utf8"), proguard1);
    } finally {
      rmSync(base, { recursive: true, force: true });
    }
  });
}

test("P2-1: skips commented <application>/<activity> tags, replaces single-quoted attributes, and patches existing onCreate idempotently", () => {
  const trickyManifest = `<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android">
    <!-- Example <application android:allowBackup="true" android:label="commented"> -->
    <!-- <activity android:name=".MainActivity" android:windowSoftInputMode="adjustPan" /> -->
    <!-- <uses-permission android:name="android.permission.REQUEST_INSTALL_PACKAGES" /> -->
    <application
        android:icon='@mipmap/ic_launcher'
        android:label="@string/app_name"
        android:allowBackup='true'
        android:fullBackupContent='@xml/old'
        android:dataExtractionRules='@xml/old_rules'
        android:theme="@style/Theme.App">
        <activity android:name='.MainActivity' android:windowSoftInputMode='adjustPan' android:exported="true" />
    </application>
</manifest>
`;
  const { base, javaDir } = makeMockAndroidProject("app.pigeon.desktop", trickyManifest);
  writeFileSync(
    join(javaDir, "MainActivity.kt"),
    `package app.pigeon.desktop\n\nclass MainActivity : TauriActivity() {\n    override fun onCreate(savedInstanceState: Bundle?) {\n        super.onCreate(savedInstanceState)\n    }\n}\n`,
    "utf8",
  );
  try {
    execFileSync(process.execPath, [patchScript, "--android-dir", base], {
      cwd: rootDir,
      encoding: "utf8",
    });
    const out = readFileSync(join(base, "app/src/main/AndroidManifest.xml"), "utf8");
    // Comments must remain verbatim untouched
    assert.match(out, /<!-- Example <application android:allowBackup="true" android:label="commented"> -->/);
    assert.match(out, /<!-- <activity android:name="\.MainActivity" android:windowSoftInputMode="adjustPan" \/> -->/);
    // Strip comments before asserting real attributes
    const stripped = out.replace(/<!--[\s\S]*?-->/g, "");
    assert.equal((stripped.match(/android:allowBackup=/g) ?? []).length, 1);
    assert.equal((stripped.match(/android:fullBackupContent=/g) ?? []).length, 1);
    assert.equal((stripped.match(/android:dataExtractionRules=/g) ?? []).length, 1);
    assert.equal((stripped.match(/android:windowSoftInputMode=/g) ?? []).length, 1);
    assert.equal((stripped.match(/REQUEST_INSTALL_PACKAGES/g) ?? []).length, 1);
    assert.equal((stripped.match(/PigeonUpdateFileProvider/g) ?? []).length, 1);
    assert.match(stripped, /android:allowBackup="false"/);
    assert.match(stripped, /android:fullBackupContent="false"/);
    assert.match(stripped, /android:dataExtractionRules="@xml\/pigeon_data_extraction_rules"/);
    assert.match(stripped, /android:windowSoftInputMode="adjustResize"/);
    assert.doesNotMatch(stripped, /android:allowBackup='true'/);
    assert.doesNotMatch(stripped, /adjustPan/);
    // `$&` replacement safety check (no duplicate attribute or mangled text)
    assert.match(stripped, /android:icon='@mipmap\/ic_launcher'/);

    const ma1 = readFileSync(join(javaDir, "MainActivity.kt"), "utf8");
    assert.equal((ma1.match(/BEGIN PIGEON IME INSETS/g) ?? []).length, 1);
    assert.equal((ma1.match(/override fun onCreate/g) ?? []).length, 1);
    execFileSync(process.execPath, [patchScript, "--android-dir", base], {
      cwd: rootDir,
      encoding: "utf8",
    });
    assert.equal(readFileSync(join(javaDir, "MainActivity.kt"), "utf8"), ma1);
  } finally {
    rmSync(base, { recursive: true, force: true });
  }
});

test("P1-8: coexists with Tauri default FileProvider (@xml/file_paths) and edge-to-edge MainActivity without collision", () => {
  const tauriDefaultManifest = `<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android">
    <uses-permission android:name="android.permission.INTERNET" />
    <application
        android:icon="@mipmap/ic_launcher"
        android:label="@string/app_name"
        android:theme="@style/Theme.pigeon">
        <activity
            android:name=".MainActivity"
            android:exported="true" />
        <provider
          android:name="androidx.core.content.FileProvider"
          android:authorities="\${applicationId}.fileprovider"
          android:exported="false"
          android:grantUriPermissions="true">
          <meta-data
            android:name="android.support.FILE_PROVIDER_PATHS"
            android:resource="@xml/file_paths" />
        </provider>
    </application>
</manifest>
`;
  const { base, javaDir } = makeMockAndroidProject("app.pigeon.desktop", tauriDefaultManifest);
  writeFileSync(
    join(javaDir, "MainActivity.kt"),
    `package app.pigeon.desktop\n\nimport android.os.Bundle\nimport androidx.activity.enableEdgeToEdge\n\nclass MainActivity : TauriActivity() {\n  override fun onCreate(savedInstanceState: Bundle?) {\n    enableEdgeToEdge()\n    super.onCreate(savedInstanceState)\n  }\n}\n`,
    "utf8",
  );
  try {
    execFileSync(process.execPath, [patchScript, "--android-dir", base], {
      cwd: rootDir,
      encoding: "utf8",
    });
    const out = readFileSync(join(base, "app/src/main/AndroidManifest.xml"), "utf8");
    // Tauri's default provider stays untouched while Pigeon's dedicated provider is ALSO registered
    assert.match(out, /android:authorities="\$\{applicationId\}\.fileprovider"/);
    assert.match(out, /android:resource="@xml\/file_paths"/);
    assert.match(out, /android:name="\.PigeonUpdateFileProvider"/);
    assert.match(out, /android:authorities="\$\{applicationId\}\.updates\.fileprovider"/);
    assert.match(out, /android:resource="@xml\/pigeon_file_paths"/);
    const ma = readFileSync(join(javaDir, "MainActivity.kt"), "utf8");
    assert.equal((ma.match(/import android\.os\.Bundle/g) ?? []).length, 1);
    assert.match(ma, /enableEdgeToEdge\(\)/);
    assert.match(ma, /BEGIN PIGEON IME INSETS/);
    // Idempotent second run
    execFileSync(process.execPath, [patchScript, "--android-dir", base], {
      cwd: rootDir,
      encoding: "utf8",
    });
    assert.equal(readFileSync(join(base, "app/src/main/AndroidManifest.xml"), "utf8"), out);
    assert.equal(readFileSync(join(javaDir, "MainActivity.kt"), "utf8"), ma);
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
