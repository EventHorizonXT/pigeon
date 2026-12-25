// PigeonSeal v2：抗量子多收件人密封格式
// 结构：随机内容钥（CEK）加密正文；每个收件人用「X25519 + ML-KEM-768 混合 KEM」封装 CEK；
//       整个头部由发送者 Ed25519 + ML-DSA-65 双签（收件人解密前即可验签）。
// 密钥滚动：头部可选携带发送者最新 bundle（自签验证 + ML-DSA 锚比对一致才接受）。
import { randomBytes } from "@noble/hashes/utils.js";
import {
  activeRetiringEpochs,
  b64,
  bundleCanonicalHash,
  canonicalJson,
  decodeStrictB64,
  dualSign,
  dualVerify,
  normalizeFpr,
  verifyBundleSelfSig,
  type BundleV2,
  type PqKeyring,
  type SigPair,
} from "./bundle";
import {
  aeadDecrypt,
  aeadEncrypt,
  deriveKey,
  hybridCombine,
  kemDecapsulate,
  kemEncapsulate,
  x25519Keygen,
  x25519Shared,
} from "./pq";

export const SEAL_VERSION = 2;
const strictUtf8Decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

export interface SealRecipient {
  fpr: string;
  /** 一次性 X25519 公钥 */
  ex: string;
  /** ML-KEM-768 密文 */
  ct: string;
  /** 被封装的内容钥（XChaCha20-Poly1305） */
  wk: string;
  /** 封装 nonce */
  wn: string;
}

export interface SealContext {
  /** 受信房间/会话标识（如 room:https://... 或 group:... 或 dm） */
  roomId?: string;
  /** 稳定消息 ID（由发送者签入，防止外层信封替换与重放） */
  msgId?: string;
  /** 排序去重后的收件人指纹集合 */
  recipients?: string[];
}

export interface SealV2 {
  v: 2;
  /** 魔数标识（供重组后检测格式） */
  fmt: "PSEAL2";
  from: string;
  rec: SealRecipient[];
  alg: { kem: "X25519+MLKEM768"; aead: "XChaCha20-Poly1305"; sig: "Ed25519+MLDSA65" };
  /** 内容 nonce */
  nonce: string;
  /** 正文密文（CEK 加密） */
  ct: string;
  /** 可选认证上下文（签入双签与 AEAD AAD，防跨房间重放与归属替换） */
  ctx?: SealContext;
  /** 发送者 bundle 的 SHA-256 摘要（签入双签，防止事后替换或拼接 sb） */
  sbHash?: string;
  /** 发送者最新 bundle（可选，密钥滚动传播；仅在 sigOk 且 sbHash 匹配时可信） */
  sb?: BundleV2;
  /** 双签：对 canonical(去掉 sigs 与 sb 的 seal，其中 sb 已通过 sbHash 锚定) */
  sigs: SigPair;
}

export interface SealSenderIdentity {
  fpr: string;
  keyring: PqKeyring;
}

export interface SealRecipientInput {
  fpr: string;
  bundle: BundleV2;
}

function normalizeSealCtx(ctx?: SealContext): SealContext | undefined {
  if (!ctx) return undefined;
  const out: SealContext = {};
  if (ctx.roomId) out.roomId = ctx.roomId;
  if (ctx.msgId) out.msgId = ctx.msgId;
  if (ctx.recipients && ctx.recipients.length > 0) {
    out.recipients = [...new Set(ctx.recipients.map((f) => normalizeFpr(f)).filter(Boolean))].sort();
  }
  return Object.keys(out).length > 0 ? out : undefined;
}

const payloadAad = (from: string, ctx?: SealContext) =>
  new TextEncoder().encode(
    ctx ? `pigeon/seal2/v2/${from}/${canonicalJson(ctx)}` : `pigeon/seal2/v2/${from}`,
  );
const wrapAad = (from: string, to: string) => new TextEncoder().encode(`pigeon/seal2/wrap/${from}/${to}`);

const PAD_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const MAX_PAD_BASE_BYTES = 65_536;
const PAD_KEY_OVERHEAD = 9; // `,"pad":""`
const utf8Enc = new TextEncoder();

/** 计算分档随机填充后的内层 JSON 目标字节数（512 B / 2048 B / 8192 B / 4096 B 步进；超过 64 KiB 不额外填充） */
export function sealPaddingTargetBytes(baseLen: number): number | null {
  if (baseLen > MAX_PAD_BASE_BYTES) return null;
  const minWithKey = baseLen + PAD_KEY_OVERHEAD;
  if (minWithKey <= 512) return 512;
  if (minWithKey <= 2048) return 2048;
  if (minWithKey <= 8192) return 8192;
  return Math.ceil(minWithKey / 4096) * 4096;
}

function buildRandomPadString(len: number): string {
  if (len <= 0) return "";
  const rnd = randomBytes(len);
  let out = "";
  for (let i = 0; i < len; i++) {
    out += PAD_ALPHABET[rnd[i] & 63];
  }
  return out;
}

/** 密封：加密给多个收件人（各自独立混合 KEM），并将上下文与 sbHash 纳入双签头部 */
export function sealV2(
  text: string,
  sender: SealSenderIdentity,
  recipients: SealRecipientInput[],
  opts?: { bundle?: BundleV2; ctx?: SealContext; nowMs?: number; padBucket?: boolean },
): SealV2 {
  if (recipients.length === 0) throw new Error("没有收件人");
  const from = normalizeFpr(sender.fpr);
  const normCtx = normalizeSealCtx(opts?.ctx);
  const cek = randomBytes(32);
  const nonce = randomBytes(24);
  let ts: number;
  if (opts?.nowMs !== undefined) {
    if (typeof opts.nowMs !== "number" || !Number.isSafeInteger(opts.nowMs) || opts.nowMs <= 0) {
      throw new Error("无效的时间戳参数 nowMs（必须为正安全整数）");
    }
    ts = opts.nowMs;
  } else {
    ts = Date.now();
  }
  const baseInner = canonicalJson({ text, ts });
  let innerBytes = utf8Enc.encode(baseInner);
  if (opts?.padBucket) {
    const target = sealPaddingTargetBytes(innerBytes.byteLength);
    if (target !== null) {
      const padLen = Math.max(0, target - innerBytes.byteLength - PAD_KEY_OVERHEAD);
      const paddedInner = canonicalJson({ pad: buildRandomPadString(padLen), text, ts });
      innerBytes = utf8Enc.encode(paddedInner);
    }
  }
  const aad = payloadAad(from, normCtx);
  const ct = aeadEncrypt(cek, nonce, innerBytes, aad);
  const sbHash = opts?.bundle ? bundleCanonicalHash(opts.bundle) : undefined;

  const base: Omit<SealV2, "sigs" | "sb"> = {
    v: SEAL_VERSION,
    fmt: "PSEAL2",
    from,
    rec: [] as SealRecipient[],
    alg: { kem: "X25519+MLKEM768", aead: "XChaCha20-Poly1305", sig: "Ed25519+MLDSA65" } as const,
    nonce: b64(nonce),
    ct: b64(ct),
    ...(normCtx ? { ctx: normCtx } : {}),
    ...(sbHash ? { sbHash } : {}),
  };

  for (const r of recipients) {
    const recFpr = normalizeFpr(r.fpr);
    const eph = x25519Keygen();
    const recXPk = decodeStrictB64(r.bundle.xPk);
    const recKemPk = decodeStrictB64(r.bundle.kemPk);
    const ssX = x25519Shared(eph.secretKey, recXPk);
    const enc = kemEncapsulate(recKemPk);
    const combined = hybridCombine(enc.sharedSecret, ssX, enc.cipherText, recKemPk);
    const wrapKey = deriveKey(combined, new TextEncoder().encode(recFpr), "pigeon/seal2/cek", 32);
    const wn = randomBytes(24);
    const wk = aeadEncrypt(wrapKey, wn, cek, wrapAad(from, recFpr));
    base.rec.push({ fpr: recFpr, ex: b64(eph.publicKey), ct: b64(enc.cipherText), wk: b64(wk), wn: b64(wn) });
  }

  const msg = new TextEncoder().encode(canonicalJson(base));
  const sigs = dualSign(
    { edSk: decodeStrictB64(sender.keyring.edSk), pqSk: decodeStrictB64(sender.keyring.mldsaSk) },
    msg,
  );
  const seal: SealV2 = { ...base, sigs };
  if (opts?.bundle) seal.sb = opts.bundle;
  return seal;
}

export interface SealOpenResult {
  text: string;
  ts: number;
  /** 双签验证通过（需要发送者公钥） */
  sigOk: boolean;
  /** 使用了未过期宽限期的旧封装钥解密 */
  viaRetiringKey: boolean;
  /** 头部携带的新 bundle 已通过双签+sbHash+锚一致+代次单调校验 */
  bundleUpdated: boolean;
  /** 附带 sb 是否与签名内的 sbHash 一致（无 sb 时为 false） */
  sbAuthentic: boolean;
  /** 认证上下文（from/roomId/msgId/recipients）是否全部与预期一致 */
  contextOk: boolean;
  ctx: SealContext | null;
}

export interface SealOpenIdentity {
  fpr: string;
  keyring: PqKeyring;
}

export interface SealOpenSender {
  /** 发送者 Ed25519 公钥（b64） */
  edPk: string;
  /** 发送者 ML-DSA 公钥（b64） */
  mldsaPk: string;
}

export interface OpenSealOptions {
  now?: number;
  expectedFrom?: string;
  expectedRoomId?: string;
  expectedMsgId?: string;
  currentSenderBundleGen?: number;
  /** P1-16: 网络消息强制要求签名上下文显式包含非空 recipients 且命中本机指纹 */
  requireRecipients?: boolean;
}

function tryOpenWithKey(
  seal: SealV2,
  epoch: { sk: string; xSk: string; pk: string },
  recipientFpr: string,
): Uint8Array | null {
  const normRec = normalizeFpr(recipientFpr);
  const rec = seal.rec.find((r) => normalizeFpr(r.fpr) === normRec);
  if (!rec) return null;
  try {
    const ssX = x25519Shared(decodeStrictB64(epoch.xSk), decodeStrictB64(rec.ex));
    const recCt = decodeStrictB64(rec.ct);
    const ssKem = kemDecapsulate(recCt, decodeStrictB64(epoch.sk));
    const combined = hybridCombine(ssKem, ssX, recCt, decodeStrictB64(epoch.pk));
    const wrapKey = deriveKey(combined, new TextEncoder().encode(rec.fpr), "pigeon/seal2/cek", 32);
    const cek = aeadDecrypt(wrapKey, decodeStrictB64(rec.wn), decodeStrictB64(rec.wk), wrapAad(seal.from, rec.fpr));
    const plain = aeadDecrypt(cek, decodeStrictB64(seal.nonce), decodeStrictB64(seal.ct), payloadAad(seal.from, seal.ctx));
    return plain;
  } catch {
    return null;
  }
}

/** 开封：按当前封装钥 → 未过期宽限期旧钥列表顺序尝试；严格验双签、sbHash、代次与上下文 */
export function openSealV2(
  seal: SealV2,
  me: SealOpenIdentity,
  senderKeys: SealOpenSender,
  opts?: OpenSealOptions,
): SealOpenResult {
  const now = opts?.now ?? Date.now();
  const header: Omit<SealV2, "sigs" | "sb"> = {
    v: seal.v,
    fmt: seal.fmt,
    from: seal.from,
    rec: seal.rec,
    alg: seal.alg,
    nonce: seal.nonce,
    ct: seal.ct,
    ...(seal.ctx !== undefined ? { ctx: seal.ctx } : {}),
    ...(seal.sbHash !== undefined ? { sbHash: seal.sbHash } : {}),
  };
  let sigOk = false;
  try {
    sigOk = dualVerify(
      decodeStrictB64(senderKeys.edPk),
      decodeStrictB64(senderKeys.mldsaPk),
      new TextEncoder().encode(canonicalJson(header)),
      seal.sigs,
    );
  } catch {
    sigOk = false;
  }

  let plain = tryOpenWithKey(seal, { sk: me.keyring.kem.sk, xSk: me.keyring.kem.xSk, pk: me.keyring.kem.pk }, me.fpr);
  let viaRetiringKey = false;
  if (!plain) {
    const retiring = activeRetiringEpochs(me.keyring, now);
    for (const epoch of retiring) {
      plain = tryOpenWithKey(seal, { sk: epoch.sk, xSk: epoch.xSk, pk: epoch.pk }, me.fpr);
      if (plain) {
        viaRetiringKey = true;
        break;
      }
    }
  }
  if (!plain) throw new Error("无法解封：密文不匹配本身份（或对应封装钥宽限期已过期）");

  const sbAuthentic = Boolean(
    seal.sb && typeof seal.sbHash === "string" && bundleCanonicalHash(seal.sb) === seal.sbHash,
  );

  let bundleUpdated = false;
  if (sigOk && sbAuthentic && seal.sb) {
    const sb = seal.sb;
    const minGen = opts?.currentSenderBundleGen ?? 1;
    if (
      verifyBundleSelfSig(sb) &&
      sb.mldsaPk === senderKeys.mldsaPk &&
      sb.edPk === senderKeys.edPk &&
      (sb.gen ?? 1) >= minGen
    ) {
      bundleUpdated = true;
    }
  }

  let contextOk = true;
  const myNorm = normalizeFpr(me.fpr);
  if (opts?.expectedFrom && normalizeFpr(seal.from) !== normalizeFpr(opts.expectedFrom)) {
    contextOk = false;
  }
  if (opts?.expectedRoomId && seal.ctx?.roomId !== opts.expectedRoomId) {
    contextOk = false;
  }
  if (opts?.expectedMsgId && seal.ctx?.msgId !== opts.expectedMsgId) {
    contextOk = false;
  }
  if (seal.ctx?.recipients && seal.ctx.recipients.length > 0) {
    const recSet = new Set(seal.ctx.recipients.map((f) => normalizeFpr(f)));
    if (!recSet.has(myNorm)) contextOk = false;
  } else if (opts?.requireRecipients) {
    contextOk = false;
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(strictUtf8Decoder.decode(plain));
  } catch {
    throw new Error("PigeonSeal 密文内部 UTF-8 或 JSON 损坏");
  } finally {
    plain.fill(0);
  }
  if (
    !parsed ||
    typeof parsed !== "object" ||
    Array.isArray(parsed) ||
    typeof (parsed as { text?: unknown }).text !== "string" ||
    typeof (parsed as { ts?: unknown }).ts !== "number" ||
    !Number.isSafeInteger((parsed as { ts?: unknown }).ts)
  ) {
    throw new Error("PigeonSeal 密文内部结构无效");
  }
  const inner = parsed as { text: string; ts: number };
  return {
    text: inner.text,
    ts: inner.ts,
    sigOk,
    viaRetiringKey,
    bundleUpdated,
    sbAuthentic,
    contextOk,
    ctx: seal.ctx ?? null,
  };
}

/** 从 seal 中提取发送者 bundle（滚动传播）：要求 sbHash 与 sb 一致且自双签有效 */
export function extractSenderBundle(seal: SealV2): BundleV2 | null {
  if (!seal.sb || typeof seal.sbHash !== "string") return null;
  if (bundleCanonicalHash(seal.sb) !== seal.sbHash) return null;
  return verifyBundleSelfSig(seal.sb) ? seal.sb : null;
}
