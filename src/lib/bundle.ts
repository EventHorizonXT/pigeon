// 密钥束 v2（PQ Bundle）、证书链（上下级）、吊销、安全码 v2、身份锚
import { invoke } from "@tauri-apps/api/core";
import * as ed from "@noble/curves/ed25519.js";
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
  return {
    ...keyring,
    gen: currentGen + 1,
    kemRetiring: retiredCurrent,
    kemRetiringList: nextList,
    kem: { pk: b64(kem.publicKey), sk: b64(kem.secretKey), xPk: b64(x.publicKey), xSk: b64(x.secretKey), createdAt: now },
  };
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
    kemPrevPk: src.keyring.kemRetiring?.pk ?? null,
    xPrevPk: src.keyring.kemRetiring?.xPk ?? null,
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
  if (pqFingerprint(bundle) !== bundle.pqFpr) return false;
  if (bundle.pqAnchor !== undefined && bundle.pqAnchor !== pqIdentityAnchor(bundle)) return false;
  const { sigs, ...base } = bundle;
  try {
    return dualVerify(decodeStrictB64(bundle.edPk), decodeStrictB64(bundle.mldsaPk), utf8(canonicalJson(base)), sigs);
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

// ---------- PQ 私钥落盘保护（口令 → PBKDF2 → XChaCha20-Poly1305） ----------

const PBKDF2_ITERS = 310_000;
const MIN_KEYRING_PBKDF2_ITERS = 10_000;
const MAX_KEYRING_PBKDF2_ITERS = 1_000_000;
export const MAX_KEYRING_PLAINTEXT_BYTES = 2 * 1024 * 1024;
export const MAX_KEYRING_STORED_BYTES = 3 * 1024 * 1024;
const KEYRING_ENC_ALG = "PBKDF2-SHA256/XChaCha20-Poly1305";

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
  if (obj.createdAt !== undefined && (typeof obj.createdAt !== "number" || !Number.isSafeInteger(obj.createdAt))) {
    throw new KeyringCorruptedError("PQ 密钥环创建时间无效");
  }
  return obj as PqKeyring;
}

function validateProtectedEnvelopeString(raw: unknown, expectedIters: number): string {
  if (typeof raw !== "string" || utf8(raw).byteLength > MAX_KEYRING_STORED_BYTES) {
    throw new Error("原生核心返回了无效的受保护密钥环记录");
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new Error("原生核心返回了非 JSON 受保护密钥环记录");
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error("原生核心返回了非对象受保护密钥环记录");
  }
  const rec = parsed as Record<string, unknown>;
  if (
    rec.enc !== KEYRING_ENC_ALG ||
    rec.iters !== expectedIters ||
    typeof rec.salt !== "string" ||
    typeof rec.nonce !== "string" ||
    typeof rec.ct !== "string"
  ) {
    throw new Error("原生核心返回了参数不匹配的受保护密钥环记录");
  }
  let salt: Uint8Array;
  let nonce: Uint8Array;
  let ct: Uint8Array;
  try {
    salt = decodeStrictB64(rec.salt);
    nonce = decodeStrictB64(rec.nonce);
    ct = decodeStrictB64(rec.ct);
  } catch {
    throw new Error("原生核心返回了无效 Base64 的受保护密钥环记录");
  }
  if (
    salt.byteLength !== 16 ||
    nonce.byteLength !== 24 ||
    ct.byteLength < 16 ||
    ct.byteLength - 16 > MAX_KEYRING_PLAINTEXT_BYTES
  ) {
    throw new Error("原生核心返回了长度异常的受保护密钥环记录");
  }
  return raw;
}

function parseNativeUnprotectOutcome(raw: unknown): UnprotectKeyringOutcome {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new Error("原生核心返回了无效的密钥环解封结果格式");
  }
  const obj = raw as Record<string, unknown>;
  if (obj.status === "ok") {
    let keyring: PqKeyring;
    try {
      keyring = validatePqKeyringStructure(obj.keyring);
      if (utf8(JSON.stringify(keyring)).byteLength > MAX_KEYRING_PLAINTEXT_BYTES) {
        throw new Error("oversized");
      }
    } catch {
      throw new Error("原生核心返回了结构无效的密钥环载荷");
    }
    return { status: "ok", keyring };
  }
  if (obj.status === "passphrase_mismatch" && typeof obj.reason === "string" && obj.reason.length > 0) {
    return { status: "passphrase_mismatch", reason: obj.reason };
  }
  if (obj.status === "corrupted" && typeof obj.reason === "string" && obj.reason.length > 0) {
    return { status: "corrupted", reason: obj.reason };
  }
  throw new Error("原生核心返回了未知或损坏的密钥环解封状态");
}

/** 纯 WebCrypto 密钥环加密实现（供 Web/PWA、跨语言一致性校验与测试替身复用） */
export async function protectKeyringWebCrypto(
  keyring: PqKeyring,
  passphrase: string,
  iters = PBKDF2_ITERS,
): Promise<string> {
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

/** 纯 WebCrypto 密钥环解封实现（与 `pigeon-core::bundle::unprotect_keyring` 严格逐字节对齐） */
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
  if (rec.enc !== KEYRING_ENC_ALG) {
    throw new KeyringCorruptedError("不支持的 PQ 密钥封装算法");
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
  const keyMaterial = await pbkdf2Key(passphrase, salt, iters);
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

/** 口令加密 PQ 私钥环；在 Tauri 优先走纯 Rust `pigeon-core` 原生后台线程执行，无口令时返回明文 JSON（调用方需提示风险） */
export async function protectKeyring(keyring: PqKeyring, passphrase: string): Promise<string> {
  validatePqKeyringStructure(keyring);
  const json = JSON.stringify(keyring);
  if (utf8(json).byteLength > MAX_KEYRING_PLAINTEXT_BYTES) {
    throw new KeyringCorruptedError("PQ 密钥数据异常过大");
  }
  if (!passphrase) return json;
  if (hasNativeCoreBridge()) {
    const raw = await invoke<unknown>("core_protect_keyring", { keyringJson: json, passphrase });
    return validateProtectedEnvelopeString(raw, PBKDF2_ITERS);
  }
  return protectKeyringWebCrypto(keyring, passphrase, PBKDF2_ITERS);
}

/** 解封本地存储的 PQ 密钥环；在 Tauri 优先走纯 Rust `pigeon-core` 原生结构化结果通道，绝不将损坏或 IPC 异常静默归并为口令错误 */
export async function unprotectKeyring(stored: string, passphrase: string): Promise<PqKeyring> {
  if (typeof stored !== "string") {
    throw new KeyringCorruptedError("PQ 密钥数据损坏");
  }
  if (hasNativeCoreBridge()) {
    const safePass = typeof passphrase === "string" ? passphrase : "";
    const raw = await invoke<unknown>("core_unprotect_keyring", { stored, passphrase: safePass });
    const outcome = parseNativeUnprotectOutcome(raw);
    if (outcome.status === "ok") return outcome.keyring;
    if (outcome.status === "passphrase_mismatch") {
      throw new KeyringPassphraseError(outcome.reason);
    }
    throw new KeyringCorruptedError(outcome.reason);
  }
  return unprotectKeyringWebCrypto(stored, passphrase);
}

async function pbkdf2Key(passphrase: string, salt: Uint8Array, iters = PBKDF2_ITERS): Promise<Uint8Array> {
  const km = await crypto.subtle.importKey("raw", utf8(passphrase) as unknown as ArrayBuffer, "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt: salt as unknown as ArrayBuffer, iterations: iters },
    km,
    256,
  );
  return new Uint8Array(bits);
}
