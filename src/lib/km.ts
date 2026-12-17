// 密钥管理（KM）粘合层：v2 密钥束解析、吊销判定、PigeonSeal v2 检测、PGP 公钥提取
import {
  findActiveRevocation,
  normalizeFpr,
  pqIdentityAnchor,
  unb64,
  verifyBundleSelfSig,
  type BundleV2,
  type Cert,
  type ChainLookupKey,
  type Revocation,
} from "./bundle";
import type { Contact, Identity } from "./types";
import type { SealV2 } from "./seal";

const SEAL_MAGIC = "PSEAL2";
const strictUtf8Decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

export type KeyMaterialInspection =
  | { kind: "empty" }
  | { kind: "bundle-v2"; bundle: BundleV2 }
  | { kind: "pgp-v1"; pgpArmor: string }
  | { kind: "invalid"; reason: string };

/** 不依赖 JSON 键序的联系人密钥材料识别：区分合法 BundleV2、传统 PGP 公钥，以及拒绝非法 JSON/私钥静默降级。
 *  与 `pigeon-core::bundle::inspect_key_material_structural` 共用同一 ECMAScript 空白裁剪规则（含首尾 U+FEFF BOM），
 *  独立于本地存储密钥环与二进制密文封包的严格解析策略。 */
export function inspectKeyMaterial(raw: string | null | undefined): KeyMaterialInspection {
  if (!raw || !raw.trim()) return { kind: "empty" };
  const t = raw.trim();
  if (/BEGIN PGP PRIVATE KEY BLOCK/i.test(t)) {
    return { kind: "invalid", reason: "检测到私钥块，禁止作为联系人公钥使用" };
  }
  if (t.startsWith("{")) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(t);
    } catch {
      return { kind: "invalid", reason: "密钥束 JSON 解析失败" };
    }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return { kind: "invalid", reason: "密钥束格式无效" };
    }
    const bundle = parsed as BundleV2;
    if (typeof bundle.v !== "number" || !Number.isSafeInteger(bundle.v) || bundle.v !== 2) {
      return { kind: "invalid", reason: `不支持的密钥束版本: ${String((parsed as { v?: unknown }).v)}` };
    }
    if (!verifyBundleSelfSig(bundle)) {
      return { kind: "invalid", reason: "密钥束自签名或完整性校验失败" };
    }
    return { kind: "bundle-v2", bundle };
  }
  if (/BEGIN PGP PUBLIC KEY BLOCK/i.test(t)) {
    return { kind: "pgp-v1", pgpArmor: t };
  }
  return { kind: "invalid", reason: "无法识别的公钥格式" };
}

/** 联系人公钥字段是否为合法 v2 密钥束（键序无关） */
export function parseContactBundle(contact: Pick<Contact, "publicKey">): BundleV2 | null {
  const res = inspectKeyMaterial(contact.publicKey);
  return res.kind === "bundle-v2" ? res.bundle : null;
}

/** 从联系人密钥材料（v2 Bundle JSON 或 v1 PGP Armor）安全提取 OpenPGP 公钥 Armor */
export function extractPgpPublicKey(raw: string | null | undefined): string | null {
  const res = inspectKeyMaterial(raw);
  if (res.kind === "bundle-v2") return res.bundle.pgp;
  if (res.kind === "pgp-v1") return res.pgpArmor;
  return null;
}

/** 密文块重组结果是否为 PigeonSeal v2（解析级检测，不依赖键序） */
export function isSealV2(binary: Uint8Array): boolean {
  try {
    const obj = JSON.parse(strictUtf8Decoder.decode(binary)) as unknown;
    if (!obj || typeof obj !== "object" || Array.isArray(obj)) return false;
    const rec = obj as { v?: unknown; fmt?: unknown };
    return typeof rec.v === "number" && Number.isSafeInteger(rec.v) && rec.v === 2 && rec.fmt === SEAL_MAGIC;
  } catch {
    return false;
  }
}

export function parseSeal(binary: Uint8Array): SealV2 {
  return JSON.parse(strictUtf8Decoder.decode(binary)) as SealV2;
}

export function sealToBytes(seal: SealV2): Uint8Array {
  return new TextEncoder().encode(JSON.stringify(seal));
}

export interface BundleLookupEntry {
  fpr?: string | null;
  bundle: BundleV2 | null | undefined;
}

/** 公钥材料查找：按规范化真实 PGP 指纹或 PQ 锚/指纹建索引，严禁用 Armor 文本比对指纹 */
export function makeBundleLookup(sources: Array<BundleLookupEntry | BundleV2 | null | undefined>) {
  const map = new Map<string, ChainLookupKey>();
  for (const item of sources) {
    if (!item) continue;
    const bundle = "bundle" in item ? item.bundle : item;
    const explicitFpr = "bundle" in item ? item.fpr : undefined;
    if (!bundle) continue;
    const key: ChainLookupKey = {
      edPk: unb64(bundle.edPk),
      pqPk: unb64(bundle.mldsaPk),
      pqAnchor: pqIdentityAnchor(bundle),
      pqFpr: bundle.pqFpr,
    };
    if (explicitFpr) map.set(normalizeFpr(explicitFpr), key);
    if (bundle.pgpFpr) map.set(normalizeFpr(bundle.pgpFpr), key);
    if (bundle.pqFpr) map.set(normalizeFpr(bundle.pqFpr), key);
    map.set(normalizeFpr(pqIdentityAnchor(bundle)), key);
  }
  return (fpr: string): ChainLookupKey | null => {
    const norm = normalizeFpr(fpr);
    return norm ? (map.get(norm) ?? null) : null;
  };
}

export interface ContactKeyState {
  bundle: BundleV2 | null;
  /** v1 老式联系人（无 PQ 层） */
  legacy: boolean;
  /** 吊销声明（已验证且签发者获授权） */
  revokedBy: string | null;
  revokedReason: string | null;
}

/** 判定联系人吊销状态：严格按真实指纹查找签发者并校验证书链授权（仅本人自吊销或同组织上级可吊销） */
export function contactRevocation(
  contact: Contact,
  myEntry: BundleLookupEntry | null,
  allEntries: Array<BundleLookupEntry>,
  opts?: { certs?: Cert[]; trustedRoots?: Set<string>; now?: number },
): { by: string; reason: string } | null {
  const bundle = parseContactBundle(contact);
  const entries: BundleLookupEntry[] = [
    { fpr: contact.fingerprint, bundle },
    ...(myEntry ? [myEntry] : []),
    ...allEntries,
  ];
  const lookup = makeBundleLookup(entries);
  const revocationSources: Revocation[] = [];
  const allCerts: Cert[] = [...(opts?.certs ?? [])];
  for (const e of entries) {
    if (e.bundle?.revocations?.length) revocationSources.push(...e.bundle.revocations);
    if (e.bundle?.certs?.length) allCerts.push(...e.bundle.certs);
  }
  const hit = findActiveRevocation(revocationSources, contact.fingerprint ?? "", lookup, {
    certs: allCerts,
    trustedRoots: opts?.trustedRoots,
    now: opts?.now,
  });
  return hit ? { by: hit.by, reason: hit.reason } : null;
}

/** 我的身份是否已自吊销 */
export function identityRevoked(identity: Identity): boolean {
  return identity.revokedAt != null && identity.revokedAt > 0;
}

/** 汇总一张证书链的展示文本（仅作界面概览，权威判定以 verifyChain 为准） */
export function certChainSummary(certs: Cert[], subjectFpr: string): { org: string; role: string; ok: boolean } | null {
  if (!certs.length) return null;
  const norm = normalizeFpr(subjectFpr);
  const cert = certs.find((c) => normalizeFpr(c.subject) === norm);
  if (!cert) return null;
  return { org: cert.org, role: cert.role, ok: true };
}
