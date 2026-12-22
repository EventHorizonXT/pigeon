// AUTO-SYNCED from pigeon-room/core/src/auth.ts — DO NOT EDIT DIRECTLY; run "npm run sync:core" in pigeon-room/
// 密码学鉴权工具：OpenPGP 公钥指纹派生、分离签名验证、常量时间口令比较、WebCrypto 随机令牌
import * as openpgp from "openpgp";
import { isValidFpr, normalizeFpr } from "./config.js";
import type { SignatureVerifier } from "./types.js";

const encoder = new TextEncoder();

export function bytesToHex(bytes: Uint8Array): string {
  let hex = "";
  for (let i = 0; i < bytes.length; i++) {
    hex += bytes[i].toString(16).padStart(2, "0");
  }
  return hex;
}

export function randomHex(byteLength: number): string {
  const buf = new Uint8Array(byteLength);
  crypto.getRandomValues(buf);
  return bytesToHex(buf);
}

export async function sha256Bytes(data: Uint8Array): Promise<Uint8Array> {
  const copy = new Uint8Array(data.byteLength);
  copy.set(data);
  const digest = await crypto.subtle.digest("SHA-256", copy.buffer);
  return new Uint8Array(digest);
}

export async function sha256Hex(input: string | Uint8Array): Promise<string> {
  const bytes = typeof input === "string" ? encoder.encode(input) : input;
  return bytesToHex(await sha256Bytes(bytes));
}

/**
 * 常量时间字符串比较：先分别做 SHA-256 映射到等长 32 字节摘要再逐字节 XOR，
 * 避免长度泄露与早退时序侧信道。
 */
export async function constantTimeSecretEqual(a: string, b: string): Promise<boolean> {
  const [ha, hb] = await Promise.all([
    sha256Bytes(encoder.encode(a)),
    sha256Bytes(encoder.encode(b)),
  ]);
  let diff = 0;
  for (let i = 0; i < ha.length; i++) {
    diff |= ha[i] ^ hb[i];
  }
  return diff === 0;
}

export function base64ToBytes(b64: string): Uint8Array {
  const clean = b64.replace(/\s+/g, "");
  const bin = atob(clean);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

export function authPayload(kind: "pigeon-room-join" | "pigeon-room-auth", fpr: string, nonce: string): Uint8Array {
  return encoder.encode(`${kind}:${fpr}:${nonce}`);
}

/** v2 挑战载荷：绑定房间作用域（origin/room_id）、操作类型、指纹、nonce 与密钥束摘要 */
export function authPayloadV2(opts: {
  kind: "pigeon-room-join" | "pigeon-room-auth";
  scope: string;
  fpr: string;
  nonce: string;
  bundleHash?: string | null;
}): Uint8Array {
  const scope = opts.scope.trim().replace(/\/+$/, "").toLowerCase();
  const bHash = opts.bundleHash ? opts.bundleHash.toLowerCase() : "-";
  return encoder.encode(`${opts.kind}:v2:${scope}:${opts.fpr.toLowerCase()}:${opts.nonce}:${bHash}`);
}

export const openpgpVerifier: SignatureVerifier = {
  async parsePublicKey(armored: string): Promise<{ fingerprint: string; normalizedKey: string }> {
    const trimmed = armored.trim();
    if (/BEGIN PGP PRIVATE KEY BLOCK/i.test(trimmed)) {
      throw new Error("禁止提交私钥块，请仅提交公钥");
    }
    const key = await openpgp.readKey({ armoredKey: trimmed });
    if (key.isPrivate()) {
      throw new Error("禁止提交私钥，请仅提交公钥");
    }
    const fpr = normalizeFpr(key.getFingerprint());
    if (!isValidFpr(fpr)) {
      throw new Error(`指纹长度异常: ${fpr}`);
    }
    return { fingerprint: fpr, normalizedKey: trimmed };
  },

  async verifyDetached(armoredPublicKey: string, sigB64: string, data: Uint8Array): Promise<boolean> {
    try {
      const trimmed = armoredPublicKey.trim();
      if (/BEGIN PGP PRIVATE KEY BLOCK/i.test(trimmed)) return false;
      const key = await openpgp.readKey({ armoredKey: trimmed });
      if (key.isPrivate()) return false;
      const signature = await openpgp.readSignature({
        binarySignature: base64ToBytes(sigB64),
      });
      const message = await openpgp.createMessage({ binary: data });
      const result = await openpgp.verify({
        message,
        verificationKeys: key,
        signature,
      });
      if (!result.signatures.length) return false;
      for (const s of result.signatures) {
        try {
          if ((await s.verified) === true) return true;
        } catch {
          // 尝试下一个签名
        }
      }
      return false;
    } catch {
      return false;
    }
  },
};

export function sanitizePlainText(raw: string | null | undefined, maxChars: number): string {
  if (!raw || typeof raw !== "string") return "";
  const cleaned = raw.replace(/[\u0000-\u001f\u007f-\u009f]+/g, " ").trim();
  return [...cleaned].slice(0, maxChars).join("");
}

export async function extractDisplayNameFromPublicKey(armored: string): Promise<string> {
  try {
    const key = await openpgp.readKey({ armoredKey: armored.trim() });
    const raw = (key.getUserIDs()[0] ?? "").trim();
    if (!raw) return "";
    const lt = raw.indexOf("<");
    const gt = raw.lastIndexOf(">");
    let candidate = raw;
    if (lt >= 0 && gt > lt) {
      const before = raw.slice(0, lt).trim();
      const lp = before.indexOf("(");
      const rp = before.lastIndexOf(")");
      candidate = lp >= 0 && rp > lp ? before.slice(0, lp).trim() : before;
      if (!candidate) candidate = raw.slice(lt + 1, gt).trim();
    } else if (raw.endsWith(")")) {
      const lp = raw.indexOf("(");
      if (lp >= 0) {
        const before = raw.slice(0, lp).trim();
        if (before) candidate = before;
      }
    }
    return sanitizePlainText(candidate, 64);
  } catch {
    return "";
  }
}

export async function derivePqAnchorPreview(bundle: string | null): Promise<string | null> {
  if (!bundle || !bundle.trim()) return null;
  try {
    const parsed = JSON.parse(bundle) as Record<string, unknown>;
    if (typeof parsed.edPk === "string" && typeof parsed.mldsaPk === "string") {
      return (await sha256Hex(`${parsed.edPk}:${parsed.mldsaPk}`)).slice(0, 16);
    }
  } catch {
    // 非 JSON 束退回整束 SHA-256 预览
  }
  return (await sha256Hex(bundle)).slice(0, 16);
}
