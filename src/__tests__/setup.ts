// vitest 的 jsdom 环境里 TextEncoder 来自 Node，返回 Node 域的 Uint8Array，
// 而 openpgp.js 用全局 Uint8Array.prototype 做判断，跨域会误判失败。
// 探测两者的域是否一致，不一致时把全局 Uint8Array 指到 TextEncoder 的构造器。
const sample = new TextEncoder().encode("probe");
if (!Uint8Array.prototype.isPrototypeOf(sample)) {
  (globalThis as { Uint8Array: unknown }).Uint8Array = sample.constructor;
}
