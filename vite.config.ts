import { createHash } from "node:crypto";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { defineConfig, type Plugin } from "vitest/config";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

const pkg = JSON.parse(readFileSync(new URL("./package.json", import.meta.url), "utf8")) as { version: string };

/** P1-27: 构建时自动把所有 Vite 哈希 JS/CSS/HTML 静态产物注入 dist/sw.js 预缓存列表，保证首次访问后即可完整离线冷启动 */
function pigeonPwaPrecachePlugin(): Plugin {
  return {
    name: "pigeon-pwa-precache",
    apply: "build",
    writeBundle(options, bundle) {
      const outDir = options.dir ?? "dist";
      const swPath = join(outDir, "sw.js");
      if (!existsSync(swPath)) return;
      const assets = Object.keys(bundle)
        .filter((f) => !f.endsWith(".map") && f !== "sw.js")
        .sort()
        .map((f) => `./${f.replace(/^\/+/, "")}`);
      const buildHash = createHash("sha256")
        .update(`${pkg.version}:${assets.join(",")}`)
        .digest("hex")
        .slice(0, 12);
      const swRaw = readFileSync(swPath, "utf8");
      const patched = swRaw
        .replace(/\/\*__PRECACHE_VERSION__\*\/"[^"]*"/, `/*__PRECACHE_VERSION__*/"${pkg.version}-${buildHash}"`)
        .replace(/\/\*__PRECACHE_ASSETS__\*\/\[[^\]]*\]/, `/*__PRECACHE_ASSETS__*/${JSON.stringify(assets)}`);
      writeFileSync(swPath, patched, "utf8");
    },
  };
}

export default defineConfig({
  base: "./",
  define: {
    __APP_VERSION__: JSON.stringify(pkg.version),
  },
  plugins: [react(), tailwindcss(), pigeonPwaPrecachePlugin()],
  clearScreen: false,
  server: {
    port: 5173,
    strictPort: true,
  },
  test: {
    environment: "node",
    include: ["src/**/*.test.{ts,tsx}"],
    setupFiles: ["src/__tests__/setup.ts"],
    testTimeout: 30_000,
  },
});
