// 密钥束 v2（PQ Bundle）、证书链（上下级）、吊销、安全码 v2、身份锚
import * as ed from "@noble/curves/ed25519.js";
import { argon2id } from "@noble/hashes/argon2.js";
import {
  aeadDecrypt,
  aeadEncrypt,
  dsaKeygen,
  dsaSign,
  dsaVerify,
  deriveKey,
  ed25519Verify,
  kemDecapsulate,
  kemEncapsulate,
  kemKeygen,
  randomSeed,
  sha256,
  x25519Keygen,
} from "./pq";
import { sha3_256 } from "@noble/hashes/sha3.js";
import { inspectPublicKey, verifyDetachedB64 } from "./pgp";

export const BUNDLE_VERSION = 2;

export function normalizeFpr(fpr: string | null | undefined): string {
  return (fpr ?? "").trim().toLowerCase().replace(/\s+/g, "");
}

// ---------- 编码辅助 ----------

export function b64(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(bin);
}

export function unb64(s: string): Uint8Array {
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/** 严格规范标准 Base64 解码（与 Rust `base64::engine::general_purpose::STANDARD` 对齐）：
 *  拒绝空白字符、缺失填充、非法字符及非零尾部填充位。 */
export function decodeStrictB64(raw: string): Uint8Array {
  if (typeof raw !== "string") {
    throw new Error("Invalid Base64");
  }
  if (raw.length % 4 !== 0 || !/^[A-Za-z0-9+/]*={0,2}$/.test(raw)) {
    throw new Error("Invalid Base64");
  }
  const bytes = unb64(raw);
  if (b64(bytes) !== raw) {
    throw new Error("Non-canonical Base64");
  }
  return bytes;
}

function hasNativeCoreBridge(): boolean {
  if (typeof window === "undefined") return false;
  const internals = (window as unknown as { __TAURI_INTERNALS__?: { invoke?: unknown } }).__TAURI_INTERNALS__;
  return typeof internals?.invoke === "function";
}

const strictUtf8Decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  const entries = Object.entries(value as Record<string, unknown>)
    .filter(([, v]) => v !== undefined)
    .sort(([a], [b]) => (a < b ? -1 : 1))
    .map(([k, v]) => `${JSON.stringify(k)}:${canonicalJson(v)}`);
  return `{${entries.join(",")}}`;
}

function utf8(s: string): Uint8Array {
  return new TextEncoder().encode(s);
}

export function toHex(bytes: Uint8Array): string {
  return Array.from(bytes).map((b) => b.toString(16).padStart(2, "0")).join("");
}

// ---------- PQ 密钥环（本机秘密 + 轮次） ----------

export interface KemEpoch {
  /** ML-KEM-768 公钥 */
  pk: string;
  /** ML-KEM-768 私钥（仅本机） */
  sk: string;
  /** X25519 公钥（与 KEM 同代滚动） */
  xPk: string;
  /** X25519 私钥 */
  xSk: string;
  createdAt: number;
  /** 滚动宽限期截止（旧钥仍可解密）；仅 retiring 代有值 */
  until?: number;
}

export interface PqKeyring {
  /** PQ 层独立 Ed25519 双签的经典侧 */
  edPk: string;
  edSk: string;
  /** ML-DSA-65 身份签名钥（稳定锚，不随预钥滚动） */
  mldsaPk: string;
  mldsaSk: string;
  /** 封装钥组：X25519 + ML-KEM-768，一起滚动 */
  kem: KemEpoch;
  /** 上一代（宽限期内仍可解密，向后兼容字段） */
  kemRetiring: KemEpoch | null;
  /** 全部未过期的宽限期旧封装钥列表（支持连续多次滚动不丢失前代） */
  kemRetiringList?: KemEpoch[];
  /** 同代次擦除已过期宽限子私钥后保留的公开前代封装公钥（不含任何私钥），确保同 gen 密钥束 materialHash 与已部署中继一致 */
  kemPrevPk?: string | null;
  xPrevPk?: string | null;
  /** 单调递增的密钥束代次（防止旧束回滚） */
  gen?: number;
  createdAt: number;
}

/** 生成全新 PQ 密钥环（独立 Ed25519 + ML-DSA-65 身份签名钥 + X25519/ML-KEM-768 封装预钥） */
export function createKeyring(): PqKeyring {
  const edSeed = randomSeed(32);
  const edPub = ed.ed25519.getPublicKey(edSeed);
  const dsa = dsaKeygen();
  const kem = kemKeygen();
  const x = x25519Keygen();
  const now = Date.now();
  return {
    edPk: b64(edPub),
    edSk: b64(edSeed),
    mldsaPk: b64(dsa.publicKey),
    mldsaSk: b64(dsa.secretKey),
    kem: { pk: b64(kem.publicKey), sk: b64(kem.secretKey), xPk: b64(x.publicKey), xSk: b64(x.secretKey), createdAt: now },
    kemRetiring: null,
    kemRetiringList: [],
    gen: 1,
    createdAt: now,
  };
}

/** 稳定 PQ 身份锚：仅绑定长期 Ed25519 + ML-DSA-65 签名钥，预钥滚动时保持不变 */
export function pqIdentityAnchor(keys: { edPk: string; mldsaPk: string }): string {
  return toHex(sha3_256(utf8(`${keys.edPk}:${keys.mldsaPk}:anchor:${BUNDLE_VERSION}`)));
}

/** 从密钥环计算稳定 PQ 身份锚 */
export function keyringIdentityAnchor(keyring: PqKeyring): string {
  return pqIdentityAnchor({ edPk: keyring.edPk, mldsaPk: keyring.mldsaPk });
}

/** 当前封装代次指纹 pqFpr：SHA3-256( EdPk || MLDSA公钥 || KEM公钥 || X25519公钥 )。
 *  预钥滚动改变 kemPk → pqFpr 随封装钥更新；长期身份校验请使用 pqIdentityAnchor。 */
export function pqFingerprint(keys: { edPk: string; mldsaPk: string; kemPk: string; xPk: string }): string {
  return toHex(sha3_256(utf8(`${keys.edPk}:${keys.mldsaPk}:${keys.kemPk}:${keys.xPk}:${BUNDLE_VERSION}`)));
}

/** 从密钥环计算当前代次 pqFpr */
export function keyringFingerprint(keyring: PqKeyring): string {
  return pqFingerprint({ edPk: keyring.edPk, mldsaPk: keyring.mldsaPk, kemPk: keyring.kem.pk, xPk: keyring.kem.xPk });
}

// ---------- 密钥滚动 ----------

const MAX_RETIRING_EPOCHS = 8;
const MAX_KEYRING_GEN = 0xffff_ffff;

/** 返回密钥环中全部尚未过期的宽限期封装钥（按最新优先去重） */
export function activeRetiringEpochs(keyring: PqKeyring, now = Date.now()): KemEpoch[] {
  const seen = new Set<string>();
  const raw: KemEpoch[] = [];
  if (keyring.kemRetiringList?.length) raw.push(...keyring.kemRetiringList);
  if (keyring.kemRetiring) raw.push(keyring.kemRetiring);
  const out: KemEpoch[] = [];
  for (const epoch of raw) {
    if (!epoch || seen.has(epoch.pk)) continue;
    if (epoch.until != null && now > epoch.until) continue;
    seen.add(epoch.pk);
    out.push(epoch);
  }
  return out;
}

/** 返回全部已存宽限期封装钥中最早的过期时间戳（毫秒），无宽限旧钥时返回 0 */
export function earliestRetiringExpiryMs(keyring: PqKeyring): number {
  let earliest = 0;
  const raw: KemEpoch[] = [];
  if (keyring.kemRetiringList?.length) raw.push(...keyring.kemRetiringList);
  if (keyring.kemRetiring) raw.push(keyring.kemRetiring);
  for (const epoch of raw) {
    if (epoch && typeof epoch.until === "number" && Number.isSafeInteger(epoch.until) && epoch.until > 0) {
      earliest = earliest === 0 ? epoch.until : Math.min(earliest, epoch.until);
    }
  }
  return earliest;
}

/** 清理已超过宽限期的旧封装子私钥（不递增 gen、不改变当前封装钥）；保留非私密的前代公钥指针以兼容中继同代次 materialHash 校验；无过期旧钥时返回 null */
export function pruneExpiredRetiringEpochs(keyring: PqKeyring, now = Date.now()): PqKeyring | null {
  const list = keyring.kemRetiringList ?? [];
  const hasExpiredSingle = Boolean(keyring.kemRetiring && keyring.kemRetiring.until != null && now > keyring.kemRetiring.until);
  const hasExpiredInList = list.some((e) => Boolean(e && e.until != null && now > e.until));
  if (!hasExpiredSingle && !hasExpiredInList) return null;
  const publishedPrevPk = keyring.kemPrevPk ?? keyring.kemRetiring?.pk ?? null;
  const publishedXPrevPk = keyring.xPrevPk ?? keyring.kemRetiring?.xPk ?? null;
  const nextList = activeRetiringEpochs(keyring, now);
  const nextSingle = nextList[0] ?? null;
  const keepPubPointer = nextSingle
    ? nextSingle.pk !== publishedPrevPk || nextSingle.xPk !== publishedXPrevPk
    : Boolean(publishedPrevPk && publishedXPrevPk);
  const out: PqKeyring = {
    ...keyring,
    kemRetiring: nextSingle,
    kemRetiringList: nextList,
  };
  if (keepPubPointer && publishedPrevPk && publishedXPrevPk) {
    out.kemPrevPk = publishedPrevPk;
    out.xPrevPk = publishedXPrevPk;
  } else {
    delete out.kemPrevPk;
    delete out.xPrevPk;
  }
  return out;
}

/** 滚动封装钥（X25519+KEM）：当前代转入宽限列表（保留未过期前代），代次单调递增，生成新一代。 */
export function rotateKeyring(keyring: PqKeyring, graceDays = 14, now = Date.now()): PqKeyring {
  const currentGen = keyring.gen ?? 1;
  if (
    typeof currentGen !== "number" ||
    !Number.isSafeInteger(currentGen) ||
    currentGen < 1 ||
    currentGen > MAX_KEYRING_GEN
  ) {
    throw new KeyringCorruptedError("PQ 密钥环代次无效");
  }
  if (currentGen >= MAX_KEYRING_GEN) {
    throw new Error("keyring generation overflow");
  }
  const kem = kemKeygen();
  const x = x25519Keygen();
  const retiredCurrent: KemEpoch = { ...keyring.kem, until: now + graceDays * 86400_000 };
  const prevActive = activeRetiringEpochs(keyring, now).filter((e) => e.pk !== retiredCurrent.pk);
  const nextList = [retiredCurrent, ...prevActive].slice(0, MAX_RETIRING_EPOCHS);
  const nextKeyring: PqKeyring = {
    ...keyring,
    gen: currentGen + 1,
    kemRetiring: retiredCurrent,
    kemRetiringList: nextList,
    kem: { pk: b64(kem.publicKey), sk: b64(kem.secretKey), xPk: b64(x.publicKey), xSk: b64(x.secretKey), createdAt: now },
  };
  delete nextKeyring.kemPrevPk;
  delete nextKeyring.xPrevPk;
  return nextKeyring;
}

// ---------- 双签（Ed25519 + ML-DSA-65，AND 组合） ----------

export interface SigPair {
  ed: string;
  pq: string;
}

export interface SignKeys {
  /** Ed25519 私钥（32B seed） */
  edSk: Uint8Array;
  /** ML-DSA-65 私钥 */
  pqSk: Uint8Array;
}

export function dualSign(keys: SignKeys, message: Uint8Array): SigPair {
  return { ed: b64(ed.ed25519.sign(message, keys.edSk)), pq: b64(dsaSign(keys.pqSk, message)) };
}

export function dualVerify(edPk: Uint8Array, pqPk: Uint8Array, message: Uint8Array, sigs: SigPair): boolean {
  if (!sigs || typeof sigs.ed !== "string" || typeof sigs.pq !== "string") return false;
  try {
    const okEd = ed25519Verify(edPk, message, decodeStrictB64(sigs.ed));
    const okPq = dsaVerify(pqPk, message, decodeStrictB64(sigs.pq));
    return okEd && okPq;
  } catch {
    return false;
  }
}

function keyringSignKeys(keyring: PqKeyring): SignKeys {
  return { edSk: unb64(keyring.edSk), pqSk: unb64(keyring.mldsaSk) };
}

// ---------- v2 密钥束（对外分发的全部公钥材料） ----------

export interface BundleV2 {
  v: number;
  /** 经典 OpenPGP 公钥 armor（v1 兼容 + 中继认证） */
  pgp: string;
  /** 规范化后的 OpenPGP 指纹（40 位小写十六进制） */
  pgpFpr?: string;
  /** OpenPGP 私钥对 PQ 身份与当前代次封装钥的分离签名（base64），实现双向身份绑定 */
  pgpSig?: string;
  /** 单调递增的密钥束代次（防旧束回滚） */
  gen?: number;
  edPk: string;
  mldsaPk: string;
  kemPk: string;
  xPk: string;
  /** 上一代封装公钥（滚动宽限期） */
  kemPrevPk?: string | null;
  xPrevPk?: string | null;
  /** 当前代次 PQ 指纹（含封装钥） */
  pqFpr: string;
  /** 稳定 PQ 身份锚（仅绑定 Ed25519 + ML-DSA-65） */
  pqAnchor?: string;
  /** 组织证书链（root → … → 本人） */
  certs?: Cert[];
  /** 本 bundle 持有者已知的吊销声明 */
  revocations?: Revocation[];
  sigs: SigPair;
}

export interface BundleSource {
  pgpPublic: string;
  pgpFpr?: string;
  pgpSig?: string;
  gen?: number;
  keyring: PqKeyring;
  certs?: Cert[];
  revocations?: Revocation[];
}

/** 构造 PGP 交叉签名的规范化数据：将 PGP 身份与 PQ 长期身份钥、当前封装钥、协议版本及代次绑定 */
export function bundlePgpBindingPayload(b: {
  v: number;
  pgpFpr: string;
  edPk: string;
  mldsaPk: string;
  kemPk: string;
  xPk: string;
  gen: number;
}): Uint8Array {
  return utf8(
    canonicalJson({
      domain: "pigeon-bundle-pgp-binding-v2",
      v: b.v,
      pgpFpr: normalizeFpr(b.pgpFpr),
      edPk: b.edPk,
      mldsaPk: b.mldsaPk,
      kemPk: b.kemPk,
      xPk: b.xPk,
      gen: b.gen,
    }),
  );
}

/** 密钥束规范化 SHA-256 摘要（hex），用于消息签名绑定与挑战绑定 */
export function bundleCanonicalHash(bundle: BundleV2): string {
  return toHex(sha256(utf8(canonicalJson(bundle))));
}

/** 邀请二维码/链接防篡改身份摘要（仅绑定长期身份公钥，不受易变签名时间戳或周期预钥轮换影响） */
export function inviteIdentityHashFromMeta(meta: {
  pgpFpr: string;
  edPk: string;
  mldsaPk: string;
  pqAnchor?: string;
}): string {
  const anchor = meta.pqAnchor || pqIdentityAnchor({ edPk: meta.edPk, mldsaPk: meta.mldsaPk });
  return toHex(
    sha256(
      utf8(
        canonicalJson({
          domain: "pigeon-relay-invite-id-v1",
          v: BUNDLE_VERSION,
          pgpFpr: normalizeFpr(meta.pgpFpr),
          edPk: meta.edPk,
          mldsaPk: meta.mldsaPk,
          pqAnchor: anchor,
        }),
      ),
    ),
  );
}

/** 从 BundleV2 计算签名无关的邀请防篡改身份摘要（与 inviteIdentityHashFromMeta 完全一致） */
export function bundleInviteIdentityHash(bundle: BundleV2): string {
  return inviteIdentityHashFromMeta({
    pgpFpr: bundle.pgpFpr ?? "",
    edPk: bundle.edPk,
    mldsaPk: bundle.mldsaPk,
    pqAnchor: bundle.pqAnchor,
  });
}

export function buildBundle(src: BundleSource): BundleV2 {
  const gen = src.gen ?? src.keyring.gen ?? 1;
  const base: Omit<BundleV2, "sigs"> = {
    v: BUNDLE_VERSION,
    pgp: src.pgpPublic,
    ...(src.pgpFpr ? { pgpFpr: normalizeFpr(src.pgpFpr) } : {}),
    ...(src.pgpSig ? { pgpSig: src.pgpSig } : {}),
    gen,
    edPk: src.keyring.edPk,
    mldsaPk: src.keyring.mldsaPk,
    kemPk: src.keyring.kem.pk,
    xPk: src.keyring.kem.xPk,
    kemPrevPk: src.keyring.kemPrevPk ?? src.keyring.kemRetiring?.pk ?? null,
    xPrevPk: src.keyring.xPrevPk ?? src.keyring.kemRetiring?.xPk ?? null,
    pqFpr: keyringFingerprint(src.keyring),
    pqAnchor: keyringIdentityAnchor(src.keyring),
    certs: src.certs ?? [],
    revocations: src.revocations ?? [],
  };
  const msg = utf8(canonicalJson(base));
  return { ...base, sigs: dualSign(keyringSignKeys(src.keyring), msg) };
}

/** 构造包含 OpenPGP 交叉签名与 PQ 双签的完整双向绑定 BundleV2 */
export async function buildSignedBundle(
  src: Omit<BundleSource, "pgpSig"> & { pgpFpr: string },
  signPgpDetached: (payload: Uint8Array) => Promise<string>,
): Promise<BundleV2> {
  const gen = src.gen ?? src.keyring.gen ?? 1;
  const payload = bundlePgpBindingPayload({
    v: BUNDLE_VERSION,
    pgpFpr: src.pgpFpr,
    edPk: src.keyring.edPk,
    mldsaPk: src.keyring.mldsaPk,
    kemPk: src.keyring.kem.pk,
    xPk: src.keyring.kem.xPk,
    gen,
  });
  const pgpSig = await signPgpDetached(payload);
  return buildBundle({ ...src, gen, pgpFpr: normalizeFpr(src.pgpFpr), pgpSig });
}

/** 验证 bundle 自签名：版本/字段/拒绝私钥 + pqFpr/pqAnchor 一致 + 双签通过 */
export function verifyBundleSelfSig(bundle: BundleV2): boolean {
  if (!bundle || typeof bundle !== "object") return false;
  if (bundle.v !== BUNDLE_VERSION) return false;
  if (
    typeof bundle.pgp !== "string" ||
    typeof bundle.edPk !== "string" ||
    typeof bundle.mldsaPk !== "string" ||
    typeof bundle.kemPk !== "string" ||
    typeof bundle.xPk !== "string" ||
    typeof bundle.pqFpr !== "string" ||
    !bundle.sigs ||
    typeof bundle.sigs.ed !== "string" ||
    typeof bundle.sigs.pq !== "string"
  ) {
    return false;
  }
  if (/BEGIN PGP PRIVATE KEY BLOCK/i.test(bundle.pgp)) return false;
  if (
    bundle.gen !== undefined &&
    (typeof bundle.gen !== "number" || !Number.isSafeInteger(bundle.gen) || bundle.gen < 1 || bundle.gen > 0xffff_ffff)
  ) {
    return false;
  }
  if (bundle.certs !== undefined) {
    if (!Array.isArray(bundle.certs)) return false;
    for (const c of bundle.certs) {
      if (
        !c ||
        typeof c !== "object" ||
        Array.isArray(c) ||
        typeof c.v !== "number" ||
        !Number.isSafeInteger(c.v) ||
        c.v < 0 ||
        c.v > 0xffff_ffff ||
        typeof c.org !== "string" ||
        typeof c.subject !== "string" ||
        typeof c.subjectPq !== "string" ||
        (c.role !== "root" && c.role !== "admin" && c.role !== "member") ||
        typeof c.notBefore !== "number" ||
        !Number.isSafeInteger(c.notBefore) ||
        typeof c.notAfter !== "number" ||
        !Number.isSafeInteger(c.notAfter) ||
        typeof c.issuer !== "string" ||
        !c.sigs ||
        typeof c.sigs !== "object" ||
        Array.isArray(c.sigs) ||
        typeof c.sigs.ed !== "string" ||
        typeof c.sigs.pq !== "string"
      ) {
        return false;
      }
      try {
        if (decodeStrictB64(c.sigs.ed).byteLength !== 64 || decodeStrictB64(c.sigs.pq).byteLength !== 3309) {
          return false;
        }
      } catch {
        return false;
      }
    }
  }
  if (bundle.revocations !== undefined) {
    if (!Array.isArray(bundle.revocations)) return false;
    for (const r of bundle.revocations) {
      if (
        !r ||
        typeof r !== "object" ||
        Array.isArray(r) ||
        typeof r.v !== "number" ||
        !Number.isSafeInteger(r.v) ||
        r.v < 0 ||
        r.v > 0xffff_ffff ||
        typeof r.subject !== "string" ||
        typeof r.by !== "string" ||
        typeof r.at !== "number" ||
        !Number.isSafeInteger(r.at) ||
        typeof r.reason !== "string" ||
        !r.sigs ||
        typeof r.sigs !== "object" ||
        Array.isArray(r.sigs) ||
        typeof r.sigs.ed !== "string" ||
        typeof r.sigs.pq !== "string"
      ) {
        return false;
      }
      try {
        if (decodeStrictB64(r.sigs.ed).byteLength !== 64 || decodeStrictB64(r.sigs.pq).byteLength !== 3309) {
          return false;
        }
      } catch {
        return false;
      }
    }
  }
  if (pqFingerprint(bundle) !== bundle.pqFpr) return false;
  if (bundle.pqAnchor !== undefined && bundle.pqAnchor !== pqIdentityAnchor(bundle)) return false;
  const { sigs, ...base } = bundle;
  try {
    const edPkBytes = decodeStrictB64(bundle.edPk);
    const xPkBytes = decodeStrictB64(bundle.xPk);
    const kemPkBytes = decodeStrictB64(bundle.kemPk);
    const mldsaPkBytes = decodeStrictB64(bundle.mldsaPk);
    const edSigBytes = decodeStrictB64(sigs.ed);
    const pqSigBytes = decodeStrictB64(sigs.pq);
    if (
      edPkBytes.byteLength !== 32 ||
      xPkBytes.byteLength !== 32 ||
      kemPkBytes.byteLength !== 1184 ||
      mldsaPkBytes.byteLength !== 1952 ||
      edSigBytes.byteLength !== 64 ||
      pqSigBytes.byteLength !== 3309
    ) {
      return false;
    }
    return dualVerify(edPkBytes, mldsaPkBytes, utf8(canonicalJson(base)), sigs);
  } catch {
    return false;
  }
}

export interface BundleIntegrityResult {
  ok: boolean;
  pgpFpr: string | null;
  hasPgpSig: boolean;
  pqAnchor: string | null;
  gen: number;
  reason?: string;
}

/** 完整校验 BundleV2：自双签 + 严格解析 PGP 公钥（拒私钥） + 三方指纹比对 + OpenPGP 对 PQ 密钥交叉签名 */
export async function verifyBundleIntegrity(
  bundle: BundleV2,
  opts?: { expectedFpr?: string; requirePgpSig?: boolean },
): Promise<BundleIntegrityResult> {
  if (!verifyBundleSelfSig(bundle)) {
    return { ok: false, pgpFpr: null, hasPgpSig: false, pqAnchor: null, gen: 0, reason: "密钥束自签名或结构校验失败" };
  }
  let pgpFpr: string;
  try {
    const info = await inspectPublicKey(bundle.pgp);
    pgpFpr = normalizeFpr(info.fingerprint);
  } catch (e) {
    return {
      ok: false,
      pgpFpr: null,
      hasPgpSig: false,
      pqAnchor: null,
      gen: bundle.gen ?? 1,
      reason: e instanceof Error ? e.message : "PGP 公钥解析失败",
    };
  }
  if (opts?.expectedFpr && normalizeFpr(opts.expectedFpr) !== pgpFpr) {
    return { ok: false, pgpFpr, hasPgpSig: Boolean(bundle.pgpSig), pqAnchor: pqIdentityAnchor(bundle), gen: bundle.gen ?? 1, reason: "声明指纹与密钥束内 PGP 公钥不匹配" };
  }
  if (bundle.pgpFpr && normalizeFpr(bundle.pgpFpr) !== pgpFpr) {
    return { ok: false, pgpFpr, hasPgpSig: Boolean(bundle.pgpSig), pqAnchor: pqIdentityAnchor(bundle), gen: bundle.gen ?? 1, reason: "密钥束内置 pgpFpr 与 PGP 公钥不一致" };
  }
  const gen = bundle.gen ?? 1;
  const hasPgpSig = typeof bundle.pgpSig === "string" && bundle.pgpSig.length > 0;
  if (hasPgpSig) {
    const payload = bundlePgpBindingPayload({
      v: bundle.v,
      pgpFpr,
      edPk: bundle.edPk,
      mldsaPk: bundle.mldsaPk,
      kemPk: bundle.kemPk,
      xPk: bundle.xPk,
      gen,
    });
    const sigOk = await verifyDetachedB64(payload, bundle.pgpSig!, bundle.pgp);
    if (!sigOk) {
      return { ok: false, pgpFpr, hasPgpSig: true, pqAnchor: pqIdentityAnchor(bundle), gen, reason: "PGP 对 PQ 密钥的交叉签名无效" };
    }
  } else if (opts?.requirePgpSig) {
    return { ok: false, pgpFpr, hasPgpSig: false, pqAnchor: pqIdentityAnchor(bundle), gen, reason: "缺少 PGP 对 PQ 密钥的交叉签名" };
  }
  return { ok: true, pgpFpr, hasPgpSig, pqAnchor: pqIdentityAnchor(bundle), gen };
}

// ---------- 证书链（上下级信任） ----------

export interface Cert {
  v: number;
  org: string;
  subject: string;
  subjectPq: string;
  role: "root" | "admin" | "member";
  notBefore: number;
  notAfter: number;
  issuer: string;
  sigs: SigPair;
}

export interface Revocation {
  v: number;
  subject: string;
  by: string;
  at: number;
  reason: string;
  sigs: SigPair;
}

export interface SignContext {
  keys: SignKeys;
  issuerFpr: string;
}

/** 签发证书：root 可签 admin/member；admin 可签 member（上级→下级） */
export function issueCert(
  ctx: SignContext,
  opts: { org: string; subject: string; subjectPq: string; role: "admin" | "member" | "root"; days?: number },
): Cert {
  const now = Date.now();
  const cert: Omit<Cert, "sigs"> = {
    v: 1,
    org: opts.org,
    subject: opts.subject,
    subjectPq: opts.subjectPq,
    role: opts.role,
    notBefore: now,
    notAfter: now + (opts.days ?? 365) * 86400_000,
    issuer: ctx.issuerFpr,
  };
  const msg = utf8(canonicalJson(cert));
  return { ...cert, sigs: dualSign(ctx.keys, msg) };
}

export function verifyCert(cert: Cert, issuerEdPk: Uint8Array, issuerPqPk: Uint8Array, now = Date.now()): boolean {
  if (now < cert.notBefore || now > cert.notAfter) return false;
  const { sigs, ...base } = cert;
  return dualVerify(issuerEdPk, issuerPqPk, utf8(canonicalJson(base)), sigs);
}

export interface ChainLookupKey {
  edPk: Uint8Array;
  pqPk: Uint8Array;
  pqAnchor?: string;
  pqFpr?: string;
}

export interface ChainVerifyResult {
  ok: boolean;
  role: Cert["role"] | null;
  org: string | null;
  rootFpr?: string | null;
  reason?: string;
}

export interface VerifyChainOptions {
  /** 可选受信任根指纹集合（小写规范化）；传入后要求最终自签根必须在该集合内 */
  trustedRoots?: Set<string>;
}

function canIssueRole(issuerRole: Cert["role"], childRole: Cert["role"]): boolean {
  if (issuerRole === "root") return childRole === "admin" || childRole === "member";
  if (issuerRole === "admin") return childRole === "member";
  return false;
}

/**
 * 验证证书链：subject 证书逐级上溯至自签 root；
 * 严格校验：有效期、组织连续性、角色上下级权限、subjectPq 绑定、无环路、每级双签以及可选受信任根。
 */
export function verifyChain(
  certs: Cert[],
  subjectFpr: string,
  lookup: (fpr: string) => ChainLookupKey | null,
  now = Date.now(),
  opts?: VerifyChainOptions,
): ChainVerifyResult {
  const normSubject = normalizeFpr(subjectFpr);
  const bySubject = new Map<string, Cert>();
  for (const c of certs) {
    if (!c || typeof c.subject !== "string" || typeof c.issuer !== "string") continue;
    bySubject.set(normalizeFpr(c.subject), c);
  }
  let cert = bySubject.get(normSubject);
  if (!cert) return { ok: false, role: null, org: null, rootFpr: null, reason: "无证书" };
  if (!cert.org || typeof cert.org !== "string") {
    return { ok: false, role: null, org: null, rootFpr: null, reason: "证书组织名无效" };
  }
  const first = cert;
  const visited = new Set<string>();
  let depth = 0;
  let rootFpr: string | null = null;

  for (;;) {
    const curSub = normalizeFpr(cert.subject);
    const curIss = normalizeFpr(cert.issuer);
    if (visited.has(curSub)) return { ok: false, role: null, org: null, rootFpr: null, reason: "证书链存在环路" };
    visited.add(curSub);
    if (depth++ > 8) return { ok: false, role: null, org: null, rootFpr: null, reason: "证书链过深" };
    if (now < cert.notBefore || now > cert.notAfter) {
      return { ok: false, role: null, org: null, rootFpr: null, reason: "证书不在有效期" };
    }
    if (cert.org !== first.org) {
      return { ok: false, role: null, org: null, rootFpr: null, reason: "证书链组织不一致" };
    }
    if (!cert.subjectPq || !/^[0-9a-f]{64}$/i.test(cert.subjectPq)) {
      return { ok: false, role: null, org: null, rootFpr: null, reason: "证书缺少有效 subjectPq 绑定" };
    }
    const subKey = lookup(curSub);
    if (subKey) {
      const explicitAnchor = subKey.pqAnchor || undefined;
      const explicitFpr = subKey.pqFpr || undefined;
      const expectedAnchor = explicitAnchor ?? pqIdentityAnchor({ edPk: b64(subKey.edPk), mldsaPk: b64(subKey.pqPk) });
      const normSubPq = cert.subjectPq.toLowerCase();
      const matchesAnchor = normSubPq === expectedAnchor.toLowerCase();
      const matchesFpr = explicitFpr ? normSubPq === explicitFpr.toLowerCase() : false;
      // 兼容仅有 {edPk, pqPk} 且旧测试签入 pqFpr（未提供 pqAnchor/pqFpr）时：只要提供了 pqAnchor 或 pqFpr 就严格强匹配
      const hasExplicitBinding = explicitAnchor !== undefined || explicitFpr !== undefined;
      if (hasExplicitBinding && !matchesAnchor && !matchesFpr) {
        return { ok: false, role: null, org: null, rootFpr: null, reason: "证书 subjectPq 与主体 PQ 密钥不匹配" };
      }
    }

    const issuerKey = lookup(curIss);
    if (!issuerKey) return { ok: false, role: null, org: null, rootFpr: null, reason: `缺少 ${curIss.slice(0, 8)} 的公钥` };
    if (!verifyCert(cert, issuerKey.edPk, issuerKey.pqPk, now)) {
      return { ok: false, role: null, org: null, rootFpr: null, reason: "签名无效" };
    }

    if (curIss === curSub) {
      // 只有 role === "root" 才能自签终止
      if (cert.role !== "root") {
        return { ok: false, role: null, org: null, rootFpr: null, reason: "非根角色不允许自签终止" };
      }
      if (opts?.trustedRoots && !opts.trustedRoots.has(curSub)) {
        return { ok: false, role: null, org: null, rootFpr: null, reason: "根证书不在受信任根列表中" };
      }
      rootFpr = curSub;
      break;
    }

    if (cert.role === "root") {
      return { ok: false, role: null, org: null, rootFpr: null, reason: "根证书只能自签" };
    }
    const issuerCert = bySubject.get(curIss);
    if (!issuerCert) return { ok: false, role: null, org: null, rootFpr: null, reason: `缺少 ${curIss.slice(0, 8)} 的证书` };
    if (issuerCert.org !== first.org) {
      return { ok: false, role: null, org: null, rootFpr: null, reason: "签发者证书属于不同组织" };
    }
    if (!canIssueRole(issuerCert.role, cert.role)) {
      return { ok: false, role: null, org: null, rootFpr: null, reason: `角色 ${issuerCert.role} 无权签发 ${cert.role}` };
    }
    cert = issuerCert;
  }
  return { ok: true, role: first.role, org: first.org, rootFpr };
}

// ---------- 吊销 ----------

/** 吊销声明：by = 本人（自吊销）或同组织上级签发者 */
export function issueRevocation(ctx: SignContext, opts: { subject: string; reason: string }): Revocation {
  const rev: Omit<Revocation, "sigs"> = {
    v: 1,
    subject: normalizeFpr(opts.subject),
    by: normalizeFpr(ctx.issuerFpr),
    at: Date.now(),
    reason: opts.reason,
  };
  const msg = utf8(canonicalJson(rev));
  return { ...rev, sigs: dualSign(ctx.keys, msg) };
}

/** 校验吊销签发者权限：仅允许本人自吊销，或同一受信任组织根下的上级（root→admin/member，admin→member） */
export function isAuthorizedRevoker(
  byFpr: string,
  subjectFpr: string,
  certs: Cert[],
  lookup: (fpr: string) => ChainLookupKey | null,
  now = Date.now(),
  trustedRoots?: Set<string>,
): boolean {
  const normBy = normalizeFpr(byFpr);
  const normSub = normalizeFpr(subjectFpr);
  if (!normBy || !normSub) return false;
  if (normBy === normSub) return true;
  if (!certs.length) return false;
  const chainOpts = trustedRoots ? { trustedRoots } : undefined;
  const subChain = verifyChain(certs, normSub, lookup, now, chainOpts);
  if (!subChain.ok || !subChain.org || !subChain.rootFpr || !subChain.role) return false;
  const byChain = verifyChain(certs, normBy, lookup, now, chainOpts);
  if (!byChain.ok || !byChain.org || !byChain.rootFpr || !byChain.role) return false;
  if (subChain.org !== byChain.org || subChain.rootFpr !== byChain.rootFpr) return false;
  return canIssueRole(byChain.role, subChain.role);
}

export interface FindRevocationOptions {
  /** 用于校验同组织上下级权限的证书集合 */
  certs?: Cert[];
  /** 可选受信任根指纹集合 */
  trustedRoots?: Set<string>;
  now?: number;
  /** 自定义授权判定（覆盖默认策略） */
  isAuthorized?: (byFpr: string, subjectFpr: string) => boolean;
}

/**
 * 在吊销声明列表中找出对 subject 有效且签发者具备权限的声明（默认 fail-closed：未提供 certs/isAuthorized 时仅允许自吊销）。
 */
export function findActiveRevocation(
  revocations: Revocation[],
  subjectFpr: string,
  lookup: (fpr: string) => ChainLookupKey | null,
  opts?: FindRevocationOptions,
): Revocation | null {
  const normSub = normalizeFpr(subjectFpr);
  if (!normSub) return null;
  for (const rev of revocations) {
    if (!rev || normalizeFpr(rev.subject) !== normSub) continue;
    const normBy = normalizeFpr(rev.by);
    const authorized = opts?.isAuthorized
      ? opts.isAuthorized(normBy, normSub)
      : opts?.certs
        ? isAuthorizedRevoker(normBy, normSub, opts.certs, lookup, opts.now, opts.trustedRoots)
        : normBy === normSub;
    if (!authorized) continue;
    const key = lookup(normBy);
    if (!key) continue;
    const { sigs, ...base } = rev;
    if (dualVerify(key.edPk, key.pqPk, utf8(canonicalJson(base)), sigs)) return rev;
  }
  return null;
}

// ---------- 安全码 v2（覆盖 PGP + PQ 全部公钥材料） ----------

/** 双方 {pgpFpr, pqFpr} 排序拼接，双轮 SHA-256 → 60 位数字（仿 Signal Safety Number） */
export async function safetyNumberV2(
  a: { pgpFpr: string; pqFpr: string },
  b: { pgpFpr: string; pqFpr: string },
): Promise<string> {
  const norm = (x: { pgpFpr: string; pqFpr: string }) =>
    `${x.pgpFpr.toLowerCase().replace(/\s/g, "")}:${x.pqFpr.toLowerCase()}`;
  const [first, second] = [norm(a), norm(b)].sort();
  const input = utf8(first + "|" + second);
  const h1 = sha256(input);
  const h2 = sha256(new Uint8Array([...h1, ...utf8("pigeon-safety-v2")]));
  const buf = new Uint8Array(64);
  buf.set(h1, 0);
  buf.set(h2, 32);
  const groups: string[] = [];
  for (let g = 0; g < 12; g++) {
    let v = 0n;
    for (let i = 0; i < 5; i++) v = (v << 8n) | BigInt(buf[g * 5 + i]);
    groups.push((v % 100000n).toString().padStart(5, "0"));
  }
  return groups.join(" ");
}

// ---------- PQ 私钥落盘保护（默认 v2 Argon2id / 兼容 v1 PBKDF2 → XChaCha20-Poly1305） ----------

const PBKDF2_ITERS = 310_000;
const MIN_KEYRING_PBKDF2_ITERS = 10_000;
const MAX_KEYRING_PBKDF2_ITERS = 1_000_000;
const KEYRING_ARGON2_M_KIB = 32_768;
const KEYRING_ARGON2_T = 3;
const KEYRING_ARGON2_P = 1;
const MIN_KEYRING_ARGON2_M_KIB = 8_192;
const MAX_KEYRING_ARGON2_M_KIB = 262_144;
const MIN_KEYRING_ARGON2_T = 1;
const MAX_KEYRING_ARGON2_T = 16;
const MIN_KEYRING_ARGON2_P = 1;
const MAX_KEYRING_ARGON2_P = 4;
export const MAX_KEYRING_PLAINTEXT_BYTES = 2 * 1024 * 1024;
export const MAX_KEYRING_STORED_BYTES = 3 * 1024 * 1024;
export const KEYRING_ENC_ALG = "PBKDF2-SHA256/XChaCha20-Poly1305";
export const KEYRING_ENC_ALG_V2 = "ARGON2ID/XChaCha20-Poly1305";

export function isSupportedKeyringEncAlg(enc: unknown): boolean {
  return enc === KEYRING_ENC_ALG || enc === KEYRING_ENC_ALG_V2;
}

/** 结构化密钥环解封结果（与 `pigeon-core::bundle::UnprotectKeyringOutcome` 严格同构） */
export type UnprotectKeyringOutcome =
  | { status: "ok"; keyring: PqKeyring }
  | { status: "passphrase_mismatch"; reason: string }
  | { status: "corrupted"; reason: string };

/** 区分“本地密钥环数据损坏”与“口令不匹配”（P0-01, P1-28） */
export class KeyringCorruptedError extends Error {
  constructor(message = "PQ 密钥数据损坏") {
    super(message);
    this.name = "KeyringCorruptedError";
  }
}

/** 明确标记 PQ 密钥环口令认证失败，避免与结构损坏或运行时错误混淆（P0-01） */
export class KeyringPassphraseError extends Error {
  constructor(message = "口令错误，无法解锁 PQ 私钥") {
    super(message);
    this.name = "KeyringPassphraseError";
  }
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== b.byteLength) return false;
  let diff = 0;
  for (let i = 0; i < a.byteLength; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

function decodeFixedB64(raw: unknown, expectedLen: number, label: string): Uint8Array {
  if (typeof raw !== "string" || !raw) {
    throw new KeyringCorruptedError(`PQ 密钥环缺少字段：${label}`);
  }
  let bytes: Uint8Array;
  try {
    bytes = decodeStrictB64(raw);
  } catch {
    throw new KeyringCorruptedError(`PQ 密钥环字段 Base64 损坏：${label}`);
  }
  if (bytes.byteLength !== expectedLen) {
    throw new KeyringCorruptedError(
      `PQ 密钥环字段长度无效：${label}（预期 ${expectedLen} 字节，实际 ${bytes.byteLength} 字节）`,
    );
  }
  return bytes;
}

const KEYRING_PAIR_CHECK_MSG = new TextEncoder().encode("pigeon-keyring-pair-selftest-v1");

function validateKemEntry(entry: unknown, label: string): void {
  if (!entry || typeof entry !== "object" || Array.isArray(entry)) {
    throw new KeyringCorruptedError(`PQ 密钥环封装钥结构无效：${label}`);
  }
  const kem = entry as Partial<PqKeyring["kem"]>;
  const mlPk = decodeFixedB64(kem.pk, 1184, `${label}.pk`);
  const mlSk = decodeFixedB64(kem.sk, 2400, `${label}.sk`);
  const xPk = decodeFixedB64(kem.xPk, 32, `${label}.xPk`);
  const xSk = decodeFixedB64(kem.xSk, 32, `${label}.xSk`);
  try {
    const derivedXPk = x25519Keygen(xSk).publicKey;
    if (!bytesEqual(derivedXPk, xPk)) {
      throw new KeyringCorruptedError(`PQ 密钥环 X25519 公私钥不成对：${label}`);
    }
    // P1-28: 校验 ML-KEM-768 公私钥数学配对，杜绝公钥被替换/损坏而静默通过
    const { cipherText, sharedSecret } = kemEncapsulate(mlPk);
    const decapped = kemDecapsulate(cipherText, mlSk);
    const match = bytesEqual(sharedSecret, decapped);
    sharedSecret.fill(0);
    decapped.fill(0);
    if (!match) {
      throw new KeyringCorruptedError(`PQ 密钥环 ML-KEM-768 公私钥不成对：${label}`);
    }
  } catch (err) {
    if (err instanceof KeyringCorruptedError) throw err;
    throw new KeyringCorruptedError(`PQ 密钥环封装钥校验失败：${label}`);
  } finally {
    xSk.fill(0);
    mlSk.fill(0);
  }
  if (kem.createdAt !== undefined && (typeof kem.createdAt !== "number" || !Number.isSafeInteger(kem.createdAt))) {
    throw new KeyringCorruptedError(`PQ 密钥环时间戳无效：${label}.createdAt`);
  }
  if (
    kem.until !== undefined &&
    kem.until !== null &&
    (typeof kem.until !== "number" || !Number.isSafeInteger(kem.until))
  ) {
    throw new KeyringCorruptedError(`PQ 密钥环宽限期无效：${label}.until`);
  }
}

export function validatePqKeyringStructure(kr: unknown): PqKeyring {
  if (!kr || typeof kr !== "object" || Array.isArray(kr)) {
    throw new KeyringCorruptedError("PQ 密钥环结构无效");
  }
  if (Object.prototype.hasOwnProperty.call(kr, "enc")) {
    throw new KeyringCorruptedError("PQ 密钥环结构无效");
  }
  const obj = kr as Partial<PqKeyring>;
  const edSk = decodeFixedB64(obj.edSk, 32, "edSk");
  const edPk = decodeFixedB64(obj.edPk, 32, "edPk");
  try {
    const derivedEdPk = ed.ed25519.getPublicKey(edSk);
    if (!bytesEqual(derivedEdPk, edPk)) {
      throw new KeyringCorruptedError("PQ 密钥环 Ed25519 公私钥不成对");
    }
  } catch (err) {
    if (err instanceof KeyringCorruptedError) throw err;
    throw new KeyringCorruptedError("PQ 密钥环 Ed25519 校验失败");
  } finally {
    edSk.fill(0);
  }
  const mldsaPk = decodeFixedB64(obj.mldsaPk, 1952, "mldsaPk");
  const mldsaSk = decodeFixedB64(obj.mldsaSk, 4032, "mldsaSk");
  try {
    // P1-28: 校验 ML-DSA-65 公私钥数学配对，杜绝抗量子签名公钥被替换
    const probeSig = dsaSign(mldsaSk, KEYRING_PAIR_CHECK_MSG);
    if (!dsaVerify(mldsaPk, KEYRING_PAIR_CHECK_MSG, probeSig)) {
      throw new KeyringCorruptedError("PQ 密钥环 ML-DSA-65 公私钥不成对");
    }
  } catch (err) {
    if (err instanceof KeyringCorruptedError) throw err;
    throw new KeyringCorruptedError("PQ 密钥环 ML-DSA-65 校验失败");
  } finally {
    mldsaSk.fill(0);
  }
  validateKemEntry(obj.kem, "kem");
  if (
    obj.gen !== undefined &&
    (typeof obj.gen !== "number" || !Number.isSafeInteger(obj.gen) || obj.gen < 1 || obj.gen > 0xffff_ffff)
  ) {
    throw new KeyringCorruptedError("PQ 密钥环代次无效");
  }
  if (obj.kemRetiringList !== undefined) {
    if (!Array.isArray(obj.kemRetiringList) || obj.kemRetiringList.length > 32) {
      throw new KeyringCorruptedError("PQ 密钥环历史列表损坏");
    }
    for (let i = 0; i < obj.kemRetiringList.length; i++) {
      validateKemEntry(obj.kemRetiringList[i], `kemRetiringList[${i}]`);
    }
  }
  if (obj.kemRetiring !== undefined && obj.kemRetiring !== null) {
    validateKemEntry(obj.kemRetiring, "kemRetiring");
  }
  const hasPrevKem = obj.kemPrevPk !== undefined && obj.kemPrevPk !== null;
  const hasPrevX = obj.xPrevPk !== undefined && obj.xPrevPk !== null;
  if (hasPrevKem !== hasPrevX) {
    throw new KeyringCorruptedError("PQ 密钥环前代公开封装公钥不成对");
  }
  if (hasPrevKem) {
    decodeFixedB64(obj.kemPrevPk, 1184, "kemPrevPk");
    decodeFixedB64(obj.xPrevPk, 32, "xPrevPk");
  }
  if (obj.createdAt !== undefined && (typeof obj.createdAt !== "number" || !Number.isSafeInteger(obj.createdAt))) {
    throw new KeyringCorruptedError("PQ 密钥环创建时间无效");
  }
  return obj as PqKeyring;
}

/** 纯 JS Argon2id v2 密钥环加密实现 */
export function protectKeyringArgon2idWebCrypto(
  keyring: PqKeyring,
  passphrase: string,
  opts?: { mKiB?: number; t?: number; p?: number },
): string {
  validatePqKeyringStructure(keyring);
  const json = JSON.stringify(keyring);
  const plainBytes = utf8(json);
  if (plainBytes.byteLength > MAX_KEYRING_PLAINTEXT_BYTES) {
    plainBytes.fill(0);
    throw new KeyringCorruptedError("PQ 密钥数据异常过大");
  }
  if (!passphrase) {
    plainBytes.fill(0);
    return json;
  }
  const mKiB = opts?.mKiB ?? KEYRING_ARGON2_M_KIB;
  const t = opts?.t ?? KEYRING_ARGON2_T;
  const p = opts?.p ?? KEYRING_ARGON2_P;
  if (
    !Number.isSafeInteger(mKiB) ||
    mKiB < MIN_KEYRING_ARGON2_M_KIB ||
    mKiB > MAX_KEYRING_ARGON2_M_KIB ||
    !Number.isSafeInteger(t) ||
    t < MIN_KEYRING_ARGON2_T ||
    t > MAX_KEYRING_ARGON2_T ||
    !Number.isSafeInteger(p) ||
    p < MIN_KEYRING_ARGON2_P ||
    p > MAX_KEYRING_ARGON2_P
  ) {
    plainBytes.fill(0);
    throw new Error("PQ 密钥 Argon2id 参数超出安全边界");
  }
  const salt = randomSeed(16);
  const keyMaterial = argon2idKey(passphrase, salt, mKiB, t, p);
  const nonce = randomSeed(24);
  try {
    const ct = aeadEncrypt(keyMaterial, nonce, plainBytes);
    const out = JSON.stringify({
      v: 2,
      kdf: "ARGON2ID",
      enc: KEYRING_ENC_ALG_V2,
      mKiB,
      t,
      p,
      salt: b64(salt),
      nonce: b64(nonce),
      ct: b64(ct),
    });
    if (utf8(out).byteLength > MAX_KEYRING_STORED_BYTES) {
      throw new KeyringCorruptedError("PQ 密钥封装数据异常过大");
    }
    return out;
  } finally {
    keyMaterial.fill(0);
    plainBytes.fill(0);
  }
}

/** 纯 WebCrypto/JS 密钥环加密实现（默认 v2 Argon2id；显式传入 iters 时兼容 v1 PBKDF2-SHA256） */
export async function protectKeyringWebCrypto(
  keyring: PqKeyring,
  passphrase: string,
  iters?: number,
): Promise<string> {
  if (iters === undefined) {
    return protectKeyringArgon2idWebCrypto(keyring, passphrase);
  }
  validatePqKeyringStructure(keyring);
  const json = JSON.stringify(keyring);
  const plainBytes = utf8(json);
  if (plainBytes.byteLength > MAX_KEYRING_PLAINTEXT_BYTES) {
    plainBytes.fill(0);
    throw new KeyringCorruptedError("PQ 密钥数据异常过大");
  }
  if (!passphrase) {
    plainBytes.fill(0);
    return json;
  }
  if (
    typeof iters !== "number" ||
    !Number.isSafeInteger(iters) ||
    iters < MIN_KEYRING_PBKDF2_ITERS ||
    iters > MAX_KEYRING_PBKDF2_ITERS
  ) {
    plainBytes.fill(0);
    throw new Error("PQ 密钥迭代参数超出安全边界");
  }
  const salt = randomSeed(16);
  const keyMaterial = await pbkdf2Key(passphrase, salt, iters);
  const nonce = randomSeed(24);
  try {
    const ct = aeadEncrypt(keyMaterial, nonce, plainBytes);
    const out = JSON.stringify({
      enc: KEYRING_ENC_ALG,
      iters,
      salt: b64(salt),
      nonce: b64(nonce),
      ct: b64(ct),
    });
    if (utf8(out).byteLength > MAX_KEYRING_STORED_BYTES) {
      throw new KeyringCorruptedError("PQ 密钥封装数据异常过大");
    }
    return out;
  } finally {
    keyMaterial.fill(0);
    plainBytes.fill(0);
  }
}

/** 纯 WebCrypto/JS 密钥环解封实现（支持 v1 PBKDF2 与 v2 Argon2id，与 `pigeon-core::bundle::unprotect_keyring` 严格逐字节对齐） */
export async function unprotectKeyringWebCrypto(stored: string, passphrase: string): Promise<PqKeyring> {
  if (typeof stored !== "string") {
    throw new KeyringCorruptedError("PQ 密钥数据损坏");
  }
  const storedBytes = utf8(stored).byteLength;
  if (storedBytes > MAX_KEYRING_STORED_BYTES) {
    throw new KeyringCorruptedError("PQ 密钥数据异常过大");
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(stored);
  } catch {
    throw new KeyringCorruptedError("PQ 密钥数据损坏");
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new KeyringCorruptedError("PQ 密钥数据损坏");
  }
  const rec = parsed as Record<string, unknown>;
  if (!Object.prototype.hasOwnProperty.call(rec, "enc") || rec.enc === undefined) {
    if (storedBytes > MAX_KEYRING_PLAINTEXT_BYTES) {
      throw new KeyringCorruptedError("PQ 密钥数据异常过大");
    }
    return validatePqKeyringStructure(rec);
  }

  let kdfSpec:
    | { kind: "pbkdf2"; iters: number }
    | { kind: "argon2id"; mKiB: number; t: number; p: number };

  if (rec.enc === KEYRING_ENC_ALG) {
    if (rec.v !== undefined && rec.v !== 1) {
      throw new KeyringCorruptedError("不支持的 PQ 密钥封装版本");
    }
    if (rec.kdf !== undefined && rec.kdf !== "PBKDF2-SHA256") {
      throw new KeyringCorruptedError("不支持的 PQ 密钥派生算法");
    }
    const iters = Object.prototype.hasOwnProperty.call(rec, "iters") && rec.iters !== undefined ? rec.iters : PBKDF2_ITERS;
    if (
      typeof iters !== "number" ||
      !Number.isSafeInteger(iters) ||
      iters < MIN_KEYRING_PBKDF2_ITERS ||
      iters > MAX_KEYRING_PBKDF2_ITERS
    ) {
      throw new KeyringCorruptedError("PQ 密钥迭代参数超出安全边界");
    }
    kdfSpec = { kind: "pbkdf2", iters };
  } else if (rec.enc === KEYRING_ENC_ALG_V2) {
    if (rec.v !== 2) {
      throw new KeyringCorruptedError("不支持的 PQ 密钥封装版本");
    }
    if (rec.kdf !== "ARGON2ID") {
      throw new KeyringCorruptedError("不支持的 PQ 密钥派生算法");
    }
    if (
      typeof rec.mKiB !== "number" ||
      !Number.isSafeInteger(rec.mKiB) ||
      rec.mKiB < MIN_KEYRING_ARGON2_M_KIB ||
      rec.mKiB > MAX_KEYRING_ARGON2_M_KIB
    ) {
      throw new KeyringCorruptedError("PQ 密钥 Argon2id 内存参数超出安全边界");
    }
    if (
      typeof rec.t !== "number" ||
      !Number.isSafeInteger(rec.t) ||
      rec.t < MIN_KEYRING_ARGON2_T ||
      rec.t > MAX_KEYRING_ARGON2_T
    ) {
      throw new KeyringCorruptedError("PQ 密钥 Argon2id 时间参数超出安全边界");
    }
    if (
      typeof rec.p !== "number" ||
      !Number.isSafeInteger(rec.p) ||
      rec.p < MIN_KEYRING_ARGON2_P ||
      rec.p > MAX_KEYRING_ARGON2_P
    ) {
      throw new KeyringCorruptedError("PQ 密钥 Argon2id 并行度超出安全边界");
    }
    kdfSpec = { kind: "argon2id", mKiB: rec.mKiB, t: rec.t, p: rec.p };
  } else {
    throw new KeyringCorruptedError("不支持的 PQ 密钥封装算法");
  }

  if (typeof rec.salt !== "string" || typeof rec.nonce !== "string" || typeof rec.ct !== "string") {
    throw new KeyringCorruptedError("PQ 密钥封装字段不完整");
  }
  let salt: Uint8Array;
  let nonce: Uint8Array;
  let ct: Uint8Array;
  try {
    salt = decodeStrictB64(rec.salt);
    nonce = decodeStrictB64(rec.nonce);
    ct = decodeStrictB64(rec.ct);
  } catch {
    throw new KeyringCorruptedError("PQ 密钥 Base64 数据损坏");
  }
  if (salt.byteLength < 8 || salt.byteLength > 64 || nonce.byteLength !== 24 || ct.byteLength < 16) {
    throw new KeyringCorruptedError("PQ 密钥盐值或 nonce 长度非法");
  }
  if (ct.byteLength - 16 > MAX_KEYRING_PLAINTEXT_BYTES) {
    throw new KeyringCorruptedError("PQ 密钥数据异常过大");
  }
  if (typeof passphrase !== "string" || !passphrase) {
    throw new KeyringPassphraseError("PQ 私钥受口令保护，请输入口令");
  }
  const keyMaterial =
    kdfSpec.kind === "argon2id"
      ? argon2idKey(passphrase, salt, kdfSpec.mKiB, kdfSpec.t, kdfSpec.p)
      : await pbkdf2Key(passphrase, salt, kdfSpec.iters);
  let plain: Uint8Array;
  try {
    plain = aeadDecrypt(keyMaterial, nonce, ct);
  } catch {
    throw new KeyringPassphraseError("口令错误，无法解锁 PQ 私钥");
  } finally {
    keyMaterial.fill(0);
  }
  if (plain.byteLength > MAX_KEYRING_PLAINTEXT_BYTES) {
    plain.fill(0);
    throw new KeyringCorruptedError("PQ 密钥数据异常过大");
  }
  let decoded: unknown;
  try {
    decoded = JSON.parse(strictUtf8Decoder.decode(plain));
  } catch {
    throw new KeyringCorruptedError("PQ 密钥明文 JSON 损坏");
  } finally {
    plain.fill(0);
  }
  return validatePqKeyringStructure(decoded);
}

/** 结构化 WebCrypto 解封结果（供测试替身复用，保证与原生 IPC 协议完全同构） */
export async function unprotectKeyringDetailedWebCrypto(
  stored: string,
  passphrase: string,
): Promise<UnprotectKeyringOutcome> {
  try {
    const keyring = await unprotectKeyringWebCrypto(stored, passphrase);
    return { status: "ok", keyring };
  } catch (err) {
    if (err instanceof KeyringPassphraseError) {
      return { status: "passphrase_mismatch", reason: err.message };
    }
    if (err instanceof KeyringCorruptedError) {
      return { status: "corrupted", reason: err.message };
    }
    throw err;
  }
}

/** 口令加密 PQ 私钥环（仅限 Web/PWA；默认使用 v2 Argon2id；Tauri 原生构建必须通过 Rust 驻留的 pqSession） */
export async function protectKeyring(keyring: PqKeyring, passphrase: string): Promise<string> {
  if (hasNativeCoreBridge()) {
    throw new Error("Tauri 原生环境禁止在 WebView 直接调用 protectKeyring，请使用 Rust 驻留的 pqSession");
  }
  return protectKeyringWebCrypto(keyring, passphrase);
}

/** 解封本地存储的 PQ 密钥环（仅限 Web/PWA；Tauri 原生构建必须通过 Rust 驻留的 pqSession，禁止将裸 PQ 私钥返回 WebView） */
export async function unprotectKeyring(stored: string, passphrase: string): Promise<PqKeyring> {
  if (hasNativeCoreBridge()) {
    throw new Error("Tauri 原生环境禁止在 WebView 直接调用 unprotectKeyring，请使用 Rust 驻留的 pqSession");
  }
  return unprotectKeyringWebCrypto(stored, passphrase);
}

function argon2idKey(
  passphrase: string,
  salt: Uint8Array,
  mKiB = KEYRING_ARGON2_M_KIB,
  t = KEYRING_ARGON2_T,
  p = KEYRING_ARGON2_P,
): Uint8Array {
  const passBytes = utf8(passphrase);
  try {
    return argon2id(passBytes, salt, { m: mKiB, t, p, dkLen: 32 });
  } finally {
    passBytes.fill(0);
  }
}

async function pbkdf2Key(passphrase: string, salt: Uint8Array, iters = PBKDF2_ITERS): Promise<Uint8Array> {
  const passBytes = utf8(passphrase);
  try {
    const km = await crypto.subtle.importKey("raw", passBytes as unknown as ArrayBuffer, "PBKDF2", false, ["deriveBits"]);
    const bits = await crypto.subtle.deriveBits(
      { name: "PBKDF2", hash: "SHA-256", salt: salt as unknown as ArrayBuffer, iterations: iters },
      km,
      256,
    );
    return new Uint8Array(bits);
  } finally {
    passBytes.fill(0);
  }
}
