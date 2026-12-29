// 密鸽 PWA Service Worker（v5）：
// - 构建时自动注入全部哈希 JS/CSS/HTML 静态产物，首次安装即可离线冷启动（P1-27）
// - 仅处理本源 GET 静态资源与页面导航；严格跳过非 GET、/api/*、/health、/ws 与带 Authorization 的请求
// - 导航采用 network-first（防长期滞留旧入口），仅导航失败时回退应用壳
// - 激活时仅清理 pigeon-pwa-* 前缀的旧缓存，避免误删同源其他应用缓存
const CACHE_PREFIX = "pigeon-pwa-";
const PRECACHE_VERSION = /*__PRECACHE_VERSION__*/"v5";
const CACHE = `${CACHE_PREFIX}${PRECACHE_VERSION}`;
const SHELL = [
  "./", "./index.html", "./manifest.webmanifest", "./icons/pigeon.svg",
  "./icons/icon-192.png", "./icons/icon-512.png", "./icons/icon-maskable.png", "./icons/apple-touch-icon.png",
];
const PRECACHE_ASSETS = /*__PRECACHE_ASSETS__*/[];
const ALL_PRECACHE = Array.from(new Set([...SHELL, ...PRECACHE_ASSETS]));

self.addEventListener("install", (event) => {
  event.waitUntil(
    caches
      .open(CACHE)
      .then((c) => c.addAll(ALL_PRECACHE)),
  );
});

self.addEventListener("message", (event) => {
  if (event.data?.type === "SKIP_WAITING") event.waitUntil(self.skipWaiting());
  if (event.data?.type === "CHECK_OFFLINE" && event.ports[0]) {
    event.waitUntil((async () => {
      // 页面的入口脚本必须属于此版本，旧版本的缓存不能为新页面背书。
      const entry = event.data.entry;
      const matches = PRECACHE_ASSETS.some((path) => new URL(path, self.location.href).href === entry);
      const cache = await caches.open(CACHE);
      const urls = new Set((await cache.keys()).map((request) => request.url));
      const ready = matches && ALL_PRECACHE.every((path) => urls.has(new URL(path, self.location.href).href));
      event.ports[0].postMessage({ ready });
    })());
  }
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches
      .keys()
      .then((keys) =>
        Promise.all(
          keys
            .filter((k) => k.startsWith(CACHE_PREFIX) && k !== CACHE)
            .map((k) => caches.delete(k)),
        ),
      )
      .then(() => self.clients.claim()),
  );
});

self.addEventListener("fetch", (event) => {
  const req = event.request;
  if (req.method !== "GET") return;
  const url = new URL(req.url);
  if (url.origin !== self.location.origin) return;
  if (
    req.headers.has("authorization") ||
    url.pathname.includes("/api/") ||
    url.pathname === "/health" ||
    url.pathname.endsWith("/health") ||
    url.pathname === "/ws"
  ) {
    return;
  }

  // 页面导航：network-first，确保及时获取最新安全修复版，离线时再回退缓存壳
  if (req.mode === "navigate") {
    event.respondWith(
      // 新版入口在新版 worker 安装时随依赖一起更新，勿用网络响应单独覆盖旧缓存入口。
      fetch(req).catch(() => caches.match("./index.html", { cacheName: CACHE }).then((hit) => hit || Response.error())),
    );
    return;
  }

  // 静态资源：缓存优先 + 网络回填，失败不伪造 200 index.html
  event.respondWith(
    caches.match(req).then((hit) => {
      if (hit) return hit;
      return fetch(req).then((resp) => {
        if (resp.ok && resp.type === "basic") {
          const copy = resp.clone();
          event.waitUntil(caches.open(CACHE).then((c) => c.put(req, copy)));
        }
        return resp;
      });
    }),
  );
});
