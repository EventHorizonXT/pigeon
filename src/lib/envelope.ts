// 密鸽可靠传输信封协议：
// 将二进制密文切块、编号、加 CRC32 校验，包成人类可复制粘贴的文本信封；
// 接收端从任意粘贴文本中提取信封、校验、按序重组。
import { crc32Hex } from "./crc32";

export const BEGIN = "-----BEGIN PIGEON MESSAGE-----";
export const END = "-----END PIGEON MESSAGE-----";
export const MAX_ENVELOPE_BLOCKS = 100_000;
const WRAP = 76;

// Crockford Base32，去除易混淆的 I/L/O/U，8 字符 ≈ 40bit 消息 ID
const CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

export function randomMsgId(): string {
  const buf = new Uint8Array(8);
  crypto.getRandomValues(buf);
  let s = "";
  for (const b of buf) s += CROCKFORD[b % 32];
  return s;
}

export function bytesToBase64(bytes: Uint8Array): string {
  let bin = "";
  const CHUNK = 0x8000;
  for (let i = 0; i < bytes.length; i += CHUNK) {
    bin += String.fromCharCode(...bytes.subarray(i, i + CHUNK));
  }
  return btoa(bin);
}

export function base64ToBytes(b64: string): Uint8Array | null {
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(b64)) return null;
  try {
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  } catch {
    return null;
  }
}

function wrap(s: string, width: number): string {
  const lines: string[] = [];
  for (let i = 0; i < s.length; i += width) lines.push(s.slice(i, i + width));
  return lines.join("\n");
}

export interface BlockDraft {
  index: number;
  total: number;
  msgId: string;
  /** 完整信封文本，可直接复制 */
  text: string;
}

/** 把密文切成带编号与 CRC 的信封块 */
export function splitMessage(binary: Uint8Array, opts?: { chunkSize?: number; msgId?: string }): BlockDraft[] {
  const chunkSize = Math.max(64, opts?.chunkSize ?? 1200);
  const msgId = opts?.msgId ?? randomMsgId();
  const total = Math.max(1, Math.ceil(binary.length / chunkSize));
  if (total > MAX_ENVELOPE_BLOCKS) {
    throw new Error(`消息分块数（${total}）超过协议上限（${MAX_ENVELOPE_BLOCKS}）`);
  }
  const drafts: BlockDraft[] = [];
  for (let i = 0; i < total; i++) {
    const chunk = binary.subarray(i * chunkSize, Math.min((i + 1) * chunkSize, binary.length));
    const crc = crc32Hex(chunk);
    const body = wrap(bytesToBase64(chunk), WRAP);
    drafts.push({
      index: i + 1,
      total,
      msgId,
      text: `${BEGIN}\nID: ${msgId}\nBLOCK: ${i + 1}/${total}\nCRC: ${crc}\n\n${body}\n${END}`,
    });
  }
  return drafts;
}

export interface NetworkBlockLimits {
  maxBlocks: number;
  maxBlockBytes: number;
  maxBodyBytes?: number;
}

/** 保守默认私人中继分块上限（与默认自建 Rust pigeon-relay 128 块 × 8,192 字节严格对齐，同时兼容 Workers） */
export const DEFAULT_RELAY_BLOCK_LIMITS: Readonly<NetworkBlockLimits> = {
  maxBlocks: 128,
  maxBlockBytes: 8192,
};

/**
 * 计算满足服务端单块 UTF-8 字节上限的最大原始块字节数（扣减信封头尾、Base64 4/3 膨胀与 76 列换行）。
 */
export function maxRawChunkForBlockLimit(maxBlockBytes: number, msgIdLen = 8): number {
  // 信封固定文本长度约 107B + msgIdLen（BEGIN + ID + BLOCK + CRC + END + 换行），额外留 96B 裕量
  const overhead = 160 + Math.max(8, msgIdLen);
  const availableEncoded = Math.max(256, maxBlockBytes - overhead);
  // 76 字符每行多 1 字节 '\n' → 有效 Base64 字符占比约 76/77；每 4 Base64 字符编码 3 原始字节
  const maxB64Chars = Math.floor((availableEncoded * WRAP) / (WRAP + 1));
  return Math.max(64, Math.floor(maxB64Chars / 4) * 3);
}

/**
 * 面向网络中继/房间自动分块：在尊重服务端 maxBlockBytes 与 maxBlocks 与 maxBodyBytes 预算下自动调节块大小。
 * 若用户设置的 chunkSize 会超过 maxBlocks 或 maxBlockBytes，自动调优至安全尺寸；仍超限则抛出明确错误。
 */
export function splitMessageForNetwork(
  binary: Uint8Array,
  limits: NetworkBlockLimits,
  opts?: { preferredChunkSize?: number; msgId?: string },
): BlockDraft[] {
  if (!Number.isFinite(limits.maxBlocks) || limits.maxBlocks < 1 || !Number.isFinite(limits.maxBlockBytes) || limits.maxBlockBytes < 1) {
    throw new Error("无效的服务端分块限制（maxBlocks 与 maxBlockBytes 必须大于 0）");
  }
  const stableMsgId = opts?.msgId ?? randomMsgId();
  const safeMaxChunk = maxRawChunkForBlockLimit(limits.maxBlockBytes, stableMsgId.length);
  const minNeededChunk = Math.ceil(Math.max(1, binary.length) / Math.max(1, limits.maxBlocks));
  if (minNeededChunk > safeMaxChunk) {
    throw new Error(
      `消息密文体积过大（${(binary.length / 1024).toFixed(1)} KB），超过服务端容量上限（最多 ${limits.maxBlocks} 块 × ${limits.maxBlockBytes} B）`,
    );
  }
  let chunkSize = Math.min(Math.max(64, opts?.preferredChunkSize ?? 1200), safeMaxChunk);
  if (chunkSize < minNeededChunk) {
    chunkSize = minNeededChunk;
  }
  let drafts = splitMessage(binary, { chunkSize, msgId: stableMsgId });
  const enc = new TextEncoder();
  // 防御性校验：严格保证完整序列化信封 UTF-8 字节长度（含头尾、CRC32、换行与 Base64）绝不超限
  while (drafts.some((d) => enc.encode(d.text).byteLength > limits.maxBlockBytes) && chunkSize > 64) {
    chunkSize = Math.max(64, chunkSize - 32);
    drafts = splitMessage(binary, { chunkSize, msgId: stableMsgId });
  }
  if (drafts.some((d) => enc.encode(d.text).byteLength > limits.maxBlockBytes)) {
    throw new Error(`单块编码长度超过服务端上限（${limits.maxBlockBytes} B）`);
  }
  if (drafts.length > limits.maxBlocks) {
    throw new Error(`消息分块数（${drafts.length}）超过服务端上限（${limits.maxBlocks}）`);
  }
  if (limits.maxBodyBytes) {
    const jsonBytes = enc.encode(JSON.stringify({ blocks: drafts.map((d) => d.text) })).byteLength + 512;
    if (jsonBytes > limits.maxBodyBytes) {
      throw new Error(
        `消息体编码后体积（${(jsonBytes / 1024).toFixed(1)} KB）超过服务端请求体上限（${(limits.maxBodyBytes / 1024).toFixed(0)} KB）`,
      );
    }
  }
  return drafts;
}

export interface ParsedBlock {
  msgId: string;
  index: number;
  total: number;
  payload: Uint8Array | null;
  ok: boolean;
  error?: "bad-base64" | "crc-mismatch" | "bad-header";
  expectedCrc?: string;
  actualCrc?: string;
}

export interface ParseResult {
  blocks: ParsedBlock[];
  /** 文本中信封总数之外无法解析的数量（预留） */
  garbageCount: number;
}

const ENVELOPE_RE = new RegExp(
  `${BEGIN.replace(/-/g, "\\-")}\\s*([\\s\\S]*?)\\s*${END.replace(/-/g, "\\-")}`,
  "g",
);

/** 从粘贴文本中提取全部信封块（容忍前后夹杂无关文字，容忍 CRLF） */
export function parseBlocks(text: string): ParseResult {
  const blocks: ParsedBlock[] = [];
  ENVELOPE_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = ENVELOPE_RE.exec(text)) !== null) {
    const inner = m[1];
    const parsed = parseEnvelope(inner);
    blocks.push(parsed);
  }
  return { blocks, garbageCount: 0 };
}

function parseEnvelope(inner: string): ParsedBlock {
  let msgId = "";
  let index = 0;
  let total = 0;
  let expectedCrc = "";
  let headerOk = true;
  const payloadLines: string[] = [];

  let inPayload = false;
  for (const rawLine of inner.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!inPayload) {
      if (line === "") {
        if (msgId && total > 0) inPayload = true;
        continue;
      }
      const kv = line.match(/^(ID|BLOCK|CRC)\s*:\s*(.+)$/);
      if (kv) {
        if (kv[1] === "ID") msgId = kv[2].trim();
        if (kv[1] === "CRC") expectedCrc = kv[2].trim().toUpperCase();
        if (kv[1] === "BLOCK") {
          const bm = kv[2].trim().match(/^(\d+)\/(\d+)$/);
          if (bm) {
            index = parseInt(bm[1], 10);
            total = parseInt(bm[2], 10);
          }
        }
        continue;
      }
      // 头部出现无法识别的行，且头还没结束
      headerOk = false;
      continue;
    }
    if (line) payloadLines.push(line);
  }

  const base = {
    msgId,
    index,
    total,
    expectedCrc,
  };
  if (!msgId || !total || total > MAX_ENVELOPE_BLOCKS || index < 1 || index > total || !headerOk) {
    return { ...base, payload: null, ok: false, error: "bad-header" };
  }
  const b64 = payloadLines.join("");
  const payload = base64ToBytes(b64);
  if (!payload) {
    return { ...base, payload: null, ok: false, error: "bad-base64" };
  }
  const actualCrc = crc32Hex(payload);
  if (actualCrc !== expectedCrc) {
    return { ...base, payload: null, ok: false, error: "crc-mismatch", actualCrc };
  }
  return { ...base, payload, ok: true };
}

export interface Assembly {
  msgId: string;
  total: number;
  have: number[];
  missing: number[];
  corrupt: number[];
  /** total 不一致 / 空输入等异常 */
  inconsistent: boolean;
  /** 全部块到齐且校验通过 */
  complete: boolean;
  binary?: Uint8Array;
}

/** 将同一消息 ID 的块重组；缺块或损坏块会阻断完成，但报告齐全的进度 */
export function assemble(blocks: ParsedBlock[]): Assembly {
  if (blocks.length === 0) {
    return { msgId: "", total: 0, have: [], missing: [], corrupt: [], inconsistent: true, complete: false };
  }
  // total 以出现过的最大值为准，且要求所有块 total 一致
  const totals = new Set(blocks.map((b) => b.total));
  const total = Math.max(...totals);
  const inconsistent = totals.size !== 1 || total === 0 || total > MAX_ENVELOPE_BLOCKS;
  const msgId = blocks.find((b) => b.msgId)?.msgId ?? "";

  const byIndex = new Map<number, ParsedBlock>();
  const corrupt = new Set<number>();
  for (const b of blocks) {
    if (!b.ok) {
      if (b.index >= 1 && b.index <= total) corrupt.add(b.index);
      continue;
    }
    if (!byIndex.has(b.index)) byIndex.set(b.index, b); // 重复块取第一个
  }

  const have = [...byIndex.keys()].sort((a, b) => a - b);
  for (const idx of [...corrupt]) if (byIndex.has(idx)) corrupt.delete(idx);
  const missing: number[] = [];
  if (total <= MAX_ENVELOPE_BLOCKS) {
    for (let i = 1; i <= total; i++) {
      if (!byIndex.has(i)) missing.push(i);
    }
  }

  const complete = !inconsistent && missing.length === 0 && corrupt.size === 0;
  let binary: Uint8Array | undefined;
  if (complete) {
    const parts: Uint8Array[] = [];
    let len = 0;
    for (let i = 1; i <= total; i++) {
      const p = byIndex.get(i)!.payload!;
      parts.push(p);
      len += p.length;
    }
    binary = new Uint8Array(len);
    let off = 0;
    for (const p of parts) {
      binary.set(p, off);
      off += p.length;
    }
  }
  return { msgId, total, have, missing, corrupt: [...corrupt].sort((a, b) => a - b), inconsistent, complete, binary };
}
