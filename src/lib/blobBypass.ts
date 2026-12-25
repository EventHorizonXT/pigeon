// 加密大对象旁路容器（PGB1）与零信任中继 HTTP 传输：
// - 客户端本地以 PigeonFile v1 逐片 XChaCha20-Poly1305 AEAD 加密打包为紧凑二进制 PGB1 容器
// - 仅通过已认证中继 Bearer 会话令牌上传至 POST /blobs 或自 GET /blobs/:blobId 下载
// - 下载后强制校验精确字节数与常量时间 SHA-256（由发件人端到端签名 manifest 绑定），再逐片 AEAD 解密与整文件 SHA-256 核验
import { sha256 } from "@noble/hashes/sha2.js";
import { toHex } from "./bundle";

const PGB1_MAGIC = [0x50, 0x47, 0x42, 0x31] as const; // "PGB1"
const NONCE_LEN = 24;
export const MAX_BLOB_BYPASS_BYTES = 100 * 1024 * 1024; // 100 MiB protocol upper bound
const BLOB_ID_RE = /^[0-9a-f]{32}$/;
const SHA256_RE = /^[0-9a-f]{64}$/;
const BLOB_HTTP_IDLE_TIMEOUT_MS = 60_000;
const BLOB_UPLOAD_FLOOR_BYTES_PER_SEC = 128 * 1024; // 按 ~1 Mbps 慢速上行保守估算
const BLOB_UPLOAD_MAX_TIMEOUT_MS = 15 * 60_000;

export class BlobHttpError extends Error {
  readonly status: number;
  readonly retryAfterMs?: number;

  constructor(message: string, status: number, retryAfterMs?: number) {
    super(message);
    this.name = "BlobHttpError";
    this.status = status;
    this.retryAfterMs = retryAfterMs;
  }
}

function parseRetryAfterMs(headerVal: string | null): number | undefined {
  if (!headerVal) return undefined;
  const trimmed = headerVal.trim();
  if (/^\d+$/.test(trimmed)) {
    const secs = Number(trimmed);
    if (Number.isFinite(secs) && secs >= 0) {
      return Math.min(120_000, Math.max(500, secs * 1000));
    }
  }
  const dateMs = Date.parse(trimmed);
  if (Number.isFinite(dateMs)) {
    const delta = dateMs - Date.now();
    if (delta > 0) return Math.min(120_000, Math.max(500, delta));
  }
  return undefined;
}

/**
 * 计算 POST /blobs 上传总时限（I-8）：
 * 浏览器 fetch 无法在保持 `redirect: "error"` 凭据安全防线的前提下监听上行字节进度（改用 XHR 会失去禁用 3xx 重定向防线并可能泄露 Bearer 令牌），
 * 因此按容器尺寸以 ~1 Mbps 慢上行保守放宽上传总时限（最低 60s，最高 15min），避免大文件在慢速上行正常传输时被固定 60s 误杀。
 */
export function computeBlobUploadTimeoutMs(byteLength: number): number {
  const safeBytes = Number.isFinite(byteLength) && byteLength > 0 ? byteLength : 0;
  const transferAllowanceMs = Math.ceil((safeBytes / BLOB_UPLOAD_FLOOR_BYTES_PER_SEC) * 1000);
  return Math.min(
    BLOB_UPLOAD_MAX_TIMEOUT_MS,
    Math.max(BLOB_HTTP_IDLE_TIMEOUT_MS, BLOB_HTTP_IDLE_TIMEOUT_MS + transferAllowanceMs),
  );
}

function createTimeoutAbort(external?: AbortSignal, timeoutMs = BLOB_HTTP_IDLE_TIMEOUT_MS): {
  signal: AbortSignal;
  reset: () => void;
  cleanup: () => void;
} {
  const ctrl = new AbortController();
  const onExt = () => ctrl.abort();
  if (external?.aborted) {
    ctrl.abort();
  } else {
    external?.addEventListener("abort", onExt, { once: true });
  }
  let timer: ReturnType<typeof setTimeout> | null = setTimeout(() => ctrl.abort(), timeoutMs);
  return {
    signal: ctrl.signal,
    reset: () => {
      if (timer) clearTimeout(timer);
      if (!ctrl.signal.aborted) {
        timer = setTimeout(() => ctrl.abort(), timeoutMs);
      }
    },
    cleanup: () => {
      if (timer) {
        clearTimeout(timer);
        timer = null;
      }
      external?.removeEventListener("abort", onExt);
    },
  };
}

export interface BlobBypassPointer {
  blobId: string;
  blobSha256: string;
  blobSize: number;
}

export interface PackedBlobChunk {
  idx: number;
  nonce: Uint8Array;
  ciphertext: Uint8Array;
}

export interface UploadedBlobReceipt {
  blobId: string;
  size: number;
  sha256: string;
  expiresAt: number;
}

export function isValidBlobBypassPointer(raw: unknown): raw is BlobBypassPointer {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return false;
  const r = raw as Record<string, unknown>;
  return (
    typeof r.blobId === "string" &&
    BLOB_ID_RE.test(r.blobId) &&
    typeof r.blobSha256 === "string" &&
    SHA256_RE.test(r.blobSha256) &&
    typeof r.blobSize === "number" &&
    Number.isSafeInteger(r.blobSize) &&
    r.blobSize > 0 &&
    r.blobSize <= MAX_BLOB_BYPASS_BYTES
  );
}

export function constantTimeHexEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

export function sha256BytesHex(bytes: Uint8Array): string {
  return toHex(sha256(bytes));
}

/** 将逐片加密的 PigeonFile v1 分片打包为紧凑二进制 PGB1 容器 */
export function packEncryptedBlobContainer(chunks: PackedBlobChunk[]): Uint8Array {
  let totalSize = 8; // 4B magic + 4B u32 chunkCount
  for (let i = 0; i < chunks.length; i++) {
    const ch = chunks[i];
    if (ch.idx !== i) {
      throw new Error(`加密大对象分片序号不连续（期望 ${i}，实际 ${ch.idx}）`);
    }
    if (ch.nonce.byteLength !== NONCE_LEN) {
      throw new Error(`加密大对象分片 nonce 长度非法（${ch.nonce.byteLength}）`);
    }
    if (ch.ciphertext.byteLength < 16) {
      throw new Error("加密大对象分片密文缺少认证标签");
    }
    totalSize += 4 + NONCE_LEN + 4 + ch.ciphertext.byteLength;
    if (totalSize > MAX_BLOB_BYPASS_BYTES) {
      throw new Error("加密大对象容器超出协议体积上限");
    }
  }

  const out = new Uint8Array(totalSize);
  const view = new DataView(out.buffer, out.byteOffset, out.byteLength);
  out[0] = PGB1_MAGIC[0];
  out[1] = PGB1_MAGIC[1];
  out[2] = PGB1_MAGIC[2];
  out[3] = PGB1_MAGIC[3];
  view.setUint32(4, chunks.length, false);

  let offset = 8;
  for (const ch of chunks) {
    view.setUint32(offset, ch.idx, false);
    offset += 4;
    out.set(ch.nonce, offset);
    offset += NONCE_LEN;
    view.setUint32(offset, ch.ciphertext.byteLength, false);
    offset += 4;
    out.set(ch.ciphertext, offset);
    offset += ch.ciphertext.byteLength;
  }
  return out;
}

/** 严格解析 PGB1 容器：拒绝魔数不符、截断、越界、重复片号与尾随垃圾字节 */
export function unpackEncryptedBlobContainer(
  bytes: Uint8Array,
  expectedTotalChunks: number,
): PackedBlobChunk[] {
  if (bytes.byteLength < 8 || bytes.byteLength > MAX_BLOB_BYPASS_BYTES) {
    throw new Error("加密大对象容器体积异常");
  }
  if (
    bytes[0] !== PGB1_MAGIC[0] ||
    bytes[1] !== PGB1_MAGIC[1] ||
    bytes[2] !== PGB1_MAGIC[2] ||
    bytes[3] !== PGB1_MAGIC[3]
  ) {
    throw new Error("加密大对象容器魔数无效（非 PGB1）");
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const chunkCount = view.getUint32(4, false);
  if (chunkCount !== expectedTotalChunks) {
    throw new Error(`加密大对象分片数与签名清单不一致（容器 ${chunkCount}，清单 ${expectedTotalChunks}）`);
  }

  const out: PackedBlobChunk[] = [];
  let offset = 8;
  for (let i = 0; i < chunkCount; i++) {
    if (offset + 4 + NONCE_LEN + 4 > bytes.byteLength) {
      throw new Error("加密大对象分片头被截断");
    }
    const idx = view.getUint32(offset, false);
    offset += 4;
    if (idx !== i) {
      throw new Error(`加密大对象分片序号异常（期望 ${i}，实际 ${idx}）`);
    }
    const nonce = bytes.subarray(offset, offset + NONCE_LEN);
    offset += NONCE_LEN;
    const ctLen = view.getUint32(offset, false);
    offset += 4;
    if (ctLen < 16 || offset + ctLen > bytes.byteLength) {
      throw new Error("加密大对象分片密文长度异常或被截断");
    }
    const ciphertext = bytes.subarray(offset, offset + ctLen);
    offset += ctLen;
    out.push({ idx, nonce, ciphertext });
  }
  if (offset !== bytes.byteLength) {
    throw new Error("加密大对象容器包含未预期尾随字节");
  }
  return out;
}

export function relayHttpOriginFromWsUrl(wsUrl: string): string {
  const parsed = new URL(wsUrl);
  if (parsed.protocol === "wss:") parsed.protocol = "https:";
  else if (parsed.protocol === "ws:") parsed.protocol = "http:";
  else if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    throw new Error("不支持的中继协议");
  }
  const pathname = parsed.pathname.replace(/\/+$/, "").replace(/\/ws$/i, "").replace(/\/+$/, "");
  return `${parsed.origin}${pathname}`;
}

export async function uploadEncryptedRelayBlob(
  relayWsUrl: string,
  bearerToken: string,
  containerBytes: Uint8Array,
  fetchImpl: typeof fetch = fetch,
  signal?: AbortSignal,
  opts?: { timeoutMs?: number },
): Promise<UploadedBlobReceipt> {
  if (!bearerToken.trim()) throw new Error("缺少中继会话令牌");
  if (containerBytes.byteLength === 0 || containerBytes.byteLength > MAX_BLOB_BYPASS_BYTES) {
    throw new Error("加密大对象体积超出允许范围");
  }
  const localSha = sha256BytesHex(containerBytes);
  const origin = relayHttpOriginFromWsUrl(relayWsUrl);
  let bodyBuf: ArrayBuffer;
  if (
    containerBytes.buffer instanceof ArrayBuffer &&
    containerBytes.byteOffset === 0 &&
    containerBytes.byteLength === containerBytes.buffer.byteLength
  ) {
    bodyBuf = containerBytes.buffer;
  } else {
    bodyBuf = new ArrayBuffer(containerBytes.byteLength);
    new Uint8Array(bodyBuf).set(containerBytes);
  }
  const uploadTimeoutMs =
    typeof opts?.timeoutMs === "number" && Number.isFinite(opts.timeoutMs) && opts.timeoutMs > 0
      ? opts.timeoutMs
      : computeBlobUploadTimeoutMs(containerBytes.byteLength);
  const { signal: reqSignal, cleanup } = createTimeoutAbort(signal, uploadTimeoutMs);
  let json: Record<string, unknown>;
  try {
    const res = await fetchImpl(`${origin}/blobs`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${bearerToken}`,
        "Content-Type": "application/octet-stream",
      },
      body: bodyBuf,
      credentials: "omit",
      referrerPolicy: "no-referrer",
      redirect: "error",
      signal: reqSignal,
    });
    if (!res.ok) {
      const retryAfterMs = parseRetryAfterMs(res.headers?.get?.("Retry-After") ?? null);
      let errMsg = `中继大对象上传失败（HTTP ${res.status}）`;
      try {
        const errJson = (await res.json()) as { error?: { message?: string } };
        if (errJson?.error?.message) errMsg = errJson.error.message;
      } catch {
        // 忽略非 JSON 错误体
      }
      throw new BlobHttpError(errMsg, res.status, retryAfterMs);
    }
    json = (await res.json()) as Record<string, unknown>;
  } finally {
    cleanup();
  }
  const blobId = typeof json.blob_id === "string" ? json.blob_id : "";
  const size = typeof json.size === "number" ? json.size : -1;
  const sha = typeof json.sha256 === "string" ? json.sha256 : "";
  const expiresAt = typeof json.expires_at === "number" ? json.expires_at : 0;
  if (!BLOB_ID_RE.test(blobId) || size !== containerBytes.byteLength || !constantTimeHexEqual(sha, localSha)) {
    throw new Error("中继返回的加密大对象回执与本地摘要不一致");
  }
  return { blobId, size, sha256: localSha, expiresAt };
}

export async function downloadEncryptedRelayBlob(
  relayWsUrl: string,
  bearerToken: string,
  pointer: BlobBypassPointer,
  fetchImpl: typeof fetch = fetch,
  signal?: AbortSignal,
): Promise<Uint8Array> {
  if (!bearerToken.trim()) throw new Error("缺少中继会话令牌");
  if (!isValidBlobBypassPointer(pointer)) {
    throw new Error("加密大对象指针无效");
  }
  const origin = relayHttpOriginFromWsUrl(relayWsUrl);
  const { signal: reqSignal, reset: resetTimeout, cleanup } = createTimeoutAbort(signal);
  let buf: Uint8Array;
  try {
    const res = await fetchImpl(`${origin}/blobs/${pointer.blobId}`, {
      method: "GET",
      headers: {
        Authorization: `Bearer ${bearerToken}`,
      },
      credentials: "omit",
      referrerPolicy: "no-referrer",
      redirect: "error",
      signal: reqSignal,
    });
    if (!res.ok) {
      const retryAfterMs = parseRetryAfterMs(res.headers?.get?.("Retry-After") ?? null);
      throw new BlobHttpError(`下载加密大对象失败（HTTP ${res.status}）`, res.status, retryAfterMs);
    }
    resetTimeout();
    const clRaw = res.headers.get("Content-Length");
    if (clRaw !== null) {
      const cl = Number(clRaw);
      if (Number.isFinite(cl) && cl !== pointer.blobSize) {
        await res.body?.cancel().catch(() => {});
        throw new Error("加密大对象响应长度与签名清单不符");
      }
    }
    // 严格有界流式读取（每收到有效块刷新空闲超时）：防范不可信中继省略 Content-Length 并以 chunked 灌入超大数据造成客户端 OOM DoS，同时避免慢网速合法大文件被固定总时长误杀
    if (res.body && typeof res.body.getReader === "function") {
      const reader = res.body.getReader();
      const out = new Uint8Array(pointer.blobSize);
      let offset = 0;
      try {
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          if (!value || value.byteLength === 0) continue;
          resetTimeout();
          if (offset + value.byteLength > pointer.blobSize) {
            await reader.cancel().catch(() => {});
            throw new Error(`加密大对象响应体积超过签名清单声明（预期 ${pointer.blobSize} B）`);
          }
          out.set(value, offset);
          offset += value.byteLength;
        }
      } finally {
        reader.releaseLock();
      }
      if (offset !== pointer.blobSize) {
        throw new Error(`加密大对象字节数不符（实际 ${offset}，预期 ${pointer.blobSize}）`);
      }
      buf = out;
    } else {
      buf = new Uint8Array(await res.arrayBuffer());
      if (buf.byteLength !== pointer.blobSize) {
        throw new Error(`加密大对象字节数不符（实际 ${buf.byteLength}，预期 ${pointer.blobSize}）`);
      }
    }
  } finally {
    cleanup();
  }
  const actualSha = sha256BytesHex(buf);
  if (!constantTimeHexEqual(actualSha, pointer.blobSha256)) {
    throw new Error("加密大对象 SHA-256 校验失败（可能已被中继篡改）");
  }
  return buf;
}
