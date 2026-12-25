// 零明文离线唤醒推送（Bark / ntfy / 通用 Webhook）：
// 严格 SSRF 防御（仅限 https://、无 userinfo、拒绝全部回环/私网/链路本地/CGNAT/ULA/组播/元数据地址、redirect: "error"）
// 以及严格固定无明文载荷（绝不包含发送者指纹、昵称、消息内容或群组元数据）。

export type PushKind = "bark" | "ntfy" | "unifiedpush" | "webhook";

export const PUSH_COOLDOWN_MS = 15_000;
export const PUSH_TIMEOUT_MS = 4_000;
export const MAX_PUSH_URL_LEN = 512;
export const PUSH_WAKEUP_TITLE = "密鸽";
export const PUSH_WAKEUP_BODY = "你有一条新的加密消息";

export function normalizePushKind(raw: unknown): PushKind | null {
  if (raw === undefined || raw === null || raw === "") return "webhook";
  if (raw === "bark" || raw === "ntfy" || raw === "unifiedpush" || raw === "webhook") return raw;
  return null;
}

function isDisallowedIpv4Octets(a: number, b: number, c: number, d: number): boolean {
  if (
    !Number.isInteger(a) || !Number.isInteger(b) || !Number.isInteger(c) || !Number.isInteger(d) ||
    a < 0 || a > 255 || b < 0 || b > 255 || c < 0 || c > 255 || d < 0 || d > 255
  ) {
    return true;
  }
  if (a === 0) return true; // 0.0.0.0/8
  if (a === 10) return true; // 10.0.0.0/8
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
  if (a === 127) return true; // 127.0.0.0/8 loopback
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local & cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
  if (a === 192 && b === 0 && c === 0) return true; // 192.0.0.0/24 IETF protocol assignments
  if (a === 192 && b === 0 && c === 2) return true; // 192.0.2.0/24 TEST-NET-1
  if (a === 192 && b === 168) return true; // 192.168.0.0/16
  if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15 benchmarking
  if (a === 198 && b === 51 && c === 100) return true; // 198.51.100.0/24 TEST-NET-2
  if (a === 203 && b === 0 && c === 113) return true; // 203.0.113.0/24 TEST-NET-3
  if (a >= 224) return true; // 224.0.0.0/4 multicast + 240.0.0.0/4 reserved
  return false;
}

function parseIpv4Literal(host: string): [number, number, number, number] | null {
  const parts = host.split(".");
  if (parts.length !== 4) return null;
  const nums: number[] = [];
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    nums.push(Number(part));
  }
  return [nums[0], nums[1], nums[2], nums[3]];
}

function parseIpv6Hextets(raw: string): number[] | null {
  let host = raw.toLowerCase();
  const zoneIdx = host.indexOf("%");
  if (zoneIdx >= 0) return null; // Reject zone IDs like fe80::1%eth0

  // Convert trailing dotted-quad IPv4 suffix if present (e.g. ::ffff:127.0.0.1)
  const lastColon = host.lastIndexOf(":");
  if (lastColon >= 0 && host.slice(lastColon + 1).includes(".")) {
    const ipv4 = parseIpv4Literal(host.slice(lastColon + 1));
    if (!ipv4) return null;
    const hi = ((ipv4[0] << 8) | ipv4[1]).toString(16);
    const lo = ((ipv4[2] << 8) | ipv4[3]).toString(16);
    host = `${host.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const dbl = host.split("::");
  if (dbl.length > 2) return null;
  const left = dbl[0] ? dbl[0].split(":") : [];
  const right = dbl.length === 2 && dbl[1] ? dbl[1].split(":") : [];
  if (dbl.length === 1 && left.length !== 8) return null;
  const missing = 8 - (left.length + right.length);
  if (missing < 0) return null;

  const full = dbl.length === 2 ? [...left, ...Array<string>(missing).fill("0"), ...right] : left;
  if (full.length !== 8) return null;
  const out: number[] = [];
  for (const seg of full) {
    if (!/^[0-9a-f]{1,4}$/.test(seg)) return null;
    out.push(Number.parseInt(seg, 16));
  }
  return out;
}

export function isDisallowedHostOrIp(rawHostname: string): boolean {
  const unwrapped = rawHostname
    .trim()
    .toLowerCase()
    .replace(/^\[|\]$/g, "")
    .replace(/\.+$/, "");
  if (!unwrapped) return true;
  if (
    unwrapped === "localhost" ||
    unwrapped.endsWith(".localhost") ||
    unwrapped.endsWith(".local") ||
    unwrapped.endsWith(".internal")
  ) {
    return true;
  }

  // IPv6 literal
  if (unwrapped.includes(":")) {
    const hextets = parseIpv6Hextets(unwrapped);
    if (!hextets) return true;
    const allZero = hextets.every((h) => h === 0);
    if (allZero) return true; // ::
    const isLoopback = hextets.slice(0, 7).every((h) => h === 0) && hextets[7] === 1;
    if (isLoopback) return true; // ::1
    const first = hextets[0];
    if ((first & 0xfe00) === 0xfc00) return true; // fc00::/7 ULA
    if ((first & 0xffc0) === 0xfe80) return true; // fe80::/10 link-local
    if ((first & 0xffc0) === 0xfec0) return true; // fec0::/10 deprecated site-local
    if ((first & 0xff00) === 0xff00) return true; // ff00::/8 multicast
    if (first === 0x0100 && hextets[1] === 0 && hextets[2] === 0 && hextets[3] === 0) return true; // 100::/64 discard
    if (first === 0x0064 && hextets[1] === 0xff9b) return true; // 64:ff9b::/96 & 64:ff9b:1::/48 NAT64
    if (first === 0x2002) return true; // 2002::/16 6to4
    if (first === 0x2001 && (hextets[1] === 0x0000 || hextets[1] === 0x0db8)) return true; // Teredo & documentation
    // Reject ALL IPv4-mapped IPv6 ::ffff:0:0/96
    const isV4Mapped =
      hextets[0] === 0 &&
      hextets[1] === 0 &&
      hextets[2] === 0 &&
      hextets[3] === 0 &&
      hextets[4] === 0 &&
      hextets[5] === 0xffff;
    if (isV4Mapped) return true;
    // Also reject IPv4-compatible ::a.b.c.d
    const isV4Compat =
      hextets[0] === 0 &&
      hextets[1] === 0 &&
      hextets[2] === 0 &&
      hextets[3] === 0 &&
      hextets[4] === 0 &&
      hextets[5] === 0;
    if (isV4Compat) return true;
    return false;
  }

  // IPv4 literal (also reject single-integer / hex / octal encodings like 2130706433 or 0x7f000001)
  if (/^\d+$/.test(unwrapped) || /^0x[0-9a-f]+$/i.test(unwrapped)) {
    return true;
  }
  const ipv4 = parseIpv4Literal(unwrapped);
  if (ipv4) {
    return isDisallowedIpv4Octets(ipv4[0], ipv4[1], ipv4[2], ipv4[3]);
  }
  if (/^[0-9.]+$/.test(unwrapped)) {
    // Malformed dotted numeric host (e.g. 127.1, 0177.0.0.1)
    return true;
  }

  // Must contain a valid DNS label dot and ASCII hostname characters
  if (!unwrapped.includes(".") || !/^[a-z0-9.-]{1,253}$/.test(unwrapped)) {
    return true;
  }
  return false;
}

export function validatePushWebhookUrl(rawUrl: string): { ok: true; normalizedUrl: string } | { ok: false; error: string } {
  const trimmed = rawUrl.trim();
  if (!trimmed) return { ok: false, error: "推送地址不能为空" };
  if (trimmed.length > MAX_PUSH_URL_LEN) {
    return { ok: false, error: `推送地址长度不能超过 ${MAX_PUSH_URL_LEN} 字符` };
  }
  if (/[\u0000-\u001f\u007f\s]/.test(trimmed)) {
    return { ok: false, error: "推送地址包含非法空白或控制字符" };
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { ok: false, error: "推送地址格式无效" };
  }
  if (parsed.protocol !== "https:") {
    return { ok: false, error: "推送地址仅允许使用 https://" };
  }
  if (parsed.username !== "" || parsed.password !== "") {
    return { ok: false, error: "推送地址不允许包含用户名或密码" };
  }
  if (isDisallowedHostOrIp(parsed.hostname)) {
    return { ok: false, error: "推送地址禁止指向回环、内网、链路本地或保留地址" };
  }
  if (parsed.hash) {
    parsed.hash = "";
  }
  return { ok: true, normalizedUrl: parsed.toString() };
}

export function buildWakeupRequest(kind: PushKind): {
  headers: Record<string, string>;
  body: string;
} {
  if (kind === "bark") {
    return {
      headers: { "Content-Type": "application/json; charset=utf-8" },
      body: JSON.stringify({
        title: PUSH_WAKEUP_TITLE,
        body: PUSH_WAKEUP_BODY,
        group: "pigeon",
      }),
    };
  }
  if (kind === "ntfy") {
    return {
      headers: {
        "Content-Type": "text/plain; charset=utf-8",
        Title: "Pigeon",
        Tags: "lock",
      },
      body: PUSH_WAKEUP_BODY,
    };
  }
  if (kind === "unifiedpush") {
    return {
      headers: {
        "Content-Type": "application/octet-stream",
        TTL: "60",
        Urgency: "high",
      },
      body: "pigeon_wakeup",
    };
  }
  return {
    headers: { "Content-Type": "application/json; charset=utf-8" },
    body: JSON.stringify({
      event: "pigeon_wakeup",
      title: PUSH_WAKEUP_TITLE,
      body: PUSH_WAKEUP_BODY,
    }),
  };
}

export interface PushDispatchResult {
  ok: boolean;
  /** True when the push endpoint is permanently gone (HTTP 410, or HTTP 404 for UnifiedPush per RFC 8030 §5.2) */
  gone: boolean;
  status?: number;
}

export async function dispatchZeroPlaintextWakeupDetailed(
  url: string,
  kind: PushKind,
  fetchImpl: typeof fetch = fetch,
): Promise<PushDispatchResult> {
  const checked = validatePushWebhookUrl(url);
  if (!checked.ok) return { ok: false, gone: false };
  const reqSpec = buildWakeupRequest(kind);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), PUSH_TIMEOUT_MS);
  try {
    const res = await fetchImpl(checked.normalizedUrl, {
      method: "POST",
      headers: reqSpec.headers,
      body: reqSpec.body,
      redirect: "error",
      signal: controller.signal,
    });
    const status = res.status;
    await res.body?.cancel().catch(() => {});
    const gone = status === 410 || (kind === "unifiedpush" && status === 404);
    return { ok: res.ok, gone, status };
  } catch {
    return { ok: false, gone: false };
  } finally {
    clearTimeout(timer);
  }
}

export async function dispatchZeroPlaintextWakeup(
  url: string,
  kind: PushKind,
  fetchImpl: typeof fetch = fetch,
): Promise<boolean> {
  const res = await dispatchZeroPlaintextWakeupDetailed(url, kind, fetchImpl);
  return res.ok;
}
