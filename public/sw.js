// 密鸽 PWA Service Worker（v4）：
// - 仅处理本源 GET 静态资源与页面导航；严格跳过非 GET、/api/*、/health 与带 Authorization 的请求
// - 导航采用 network-first（防长期滞留旧入口），仅导航失败时回退应用壳
// - 激活时仅清理 pigeon-pwa-* 前缀的旧缓存，避免误删同源其他应用缓存
const CACHE_PREFIX = "pigeon-pwa-";
const CACHE = `${CACHE_PREFIX}v4`;
const SHELL = [
  "./", "./index.html", "./manifest.webmanifest", "./icons/pigeon.svg",
  "./icons/icon-192.png", "./icons/icon-512.png", "./icons/icon-maskable.png", "./icons/apple-touch-icon.png",
];

self.addEventListener("install", (event) => {
  event.waitUntil(
    caches
      .open(CACHE)
      .then((c) => c.addAll(SHELL))
      .then(() => self.skipWaiting()),
  );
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
      fetch(req)
        .then((resp) => {
          if (resp.ok) {
            const copy = resp.clone();
            event.waitUntil(caches.open(CACHE).then((c) => c.put("./index.html", copy)));
          }
          return resp;
        })
        .catch(() => caches.match("./index.html").then((hit) => hit || Response.error())),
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
