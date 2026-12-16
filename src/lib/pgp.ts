// OpenPGP 椭圆曲线密码学服务（openpgp.js 封装）
// 全部运算在本机完成；解锁后的私钥仅存在于内存，应用关闭即消失。
import * as openpgp from "openpgp";

export type CurveId = "curve25519" | "p256";

/** 专用于精确区分“口令不匹配”与“数据库/密钥损坏/系统 I/O 异常”（P0-01） */
export class PassphraseMismatchError extends Error {
  constructor(message = "口令错误") {
    super(message);
    this.name = "PassphraseMismatchError";
  }
}

export function isPassphraseMismatchError(err: unknown): boolean {
  return err instanceof PassphraseMismatchError || (err instanceof Error && err.name === "PassphraseMismatchError");
}

/** 主口令已通过独立证明或 PQ 密钥环验证，但本机 PGP 私钥包受损无法解密时抛出（严禁计入输错次数或触发抹除，P0-01） */
export class KeyringCorruptedError extends Error {
  constructor(message = "主口令验证通过，但本地私钥数据已损坏，无法解密（未计入输错次数）") {
    super(message);
    this.name = "KeyringCorruptedError";
  }
}

export function isKeyringCorruptedError(err: unknown): boolean {
  return err instanceof KeyringCorruptedError || (err instanceof Error && err.name === "KeyringCorruptedError");
}

/** openpgp.js 6.x 的 KeyID 只带原始字节，转成大写十六进制 */
function keyIdHex(kid: unknown): string | null {
  if (!kid) return null;
  const bytes = (kid as { bytes?: unknown }).bytes;
  if (typeof bytes === "string") {
    let s = "";
    for (let i = 0; i < bytes.length; i++) s += bytes.charCodeAt(i).toString(16).padStart(2, "0");
    return s.toUpperCase();
  }
  try {
    return String(kid);
  } catch {
    return null;
  }
}

export interface KeyInfo {
  fingerprint: string;
  name: string;
  email: string;
  keyId: string;
}

// ---------- 私钥会话缓存（解密后的私钥仅驻留内存） ----------

let unlockedPrivate: openpgp.PrivateKey | null = null;
let unlockedFingerprint = "";

export function isUnlocked(): boolean {
  return unlockedPrivate !== null;
}

export function unlockedFpr(): string {
  return unlockedFingerprint;
}

export function lockIdentity(): void {
  unlockedPrivate = null;
  unlockedFingerprint = "";
}

async function requireUnlocked(): Promise<openpgp.PrivateKey> {
  if (!unlockedPrivate) throw new Error("私钥未解锁，请先输入口令解锁");
  return unlockedPrivate;
}

// ---------- 密钥生成 ----------

export interface GeneratedKey {
  publicKey: string;
  privateKey: string;
  fingerprint: string;
}

export async function generateIdentity(opts: {
  name: string;
  email: string;
  passphrase?: string;
  curve?: CurveId;
}): Promise<GeneratedKey> {
  // openpgp.js 6.x：type 'curve25519' 生成现代 Ed25519(签名)+X25519(加密) 密钥对
  const params =
    opts.curve === "p256"
      ? { type: "ecc" as const, curve: "nistP256" as const }
      : { type: "curve25519" as const };
  const { privateKey, publicKey } = await openpgp.generateKey({
    ...params,
    userIDs: [{ name: opts.name, email: opts.email }],
    passphrase: opts.passphrase || undefined,
    format: "armored",
  });
  const key = await openpgp.readKey({ armoredKey: publicKey });
  return { publicKey, privateKey, fingerprint: key.getFingerprint() };
}

// ---------- 解析与导入 ----------

export async function inspectPublicKey(armored: string): Promise<KeyInfo> {
  const trimmed = armored.trim();
  if (/BEGIN PGP PRIVATE KEY BLOCK/i.test(trimmed)) {
    throw new Error("检测到私钥块，请仅提供公钥");
  }
  const key = await openpgp.readKey({ armoredKey: trimmed });
  if (key.isPrivate()) {
    throw new Error("检测到私钥，请仅提供公钥");
  }
  const uid = key.users.find((u) => u.userID)?.userID ?? { name: "", email: "" };
  return {
    fingerprint: key.getFingerprint().toLowerCase(),
    name: uid.name ?? "",
    email: uid.email ?? "",
    keyId: keyIdHex(key.getKeyID()) ?? "",
  };
}

/** 支持从二进制 OpenPGP 公钥文件（.pgp / .gpg）转换为 ASCII Armored 公钥（P2-05） */
export async function binaryPublicKeyToArmored(bytes: Uint8Array): Promise<string> {
  const key = await openpgp.readKey({ binaryKey: bytes });
  if (key.isPrivate()) {
    throw new Error("检测到二进制私钥文件，请仅提供公钥");
  }
  return key.armor();
}

/** 支持从二进制 OpenPGP 私钥文件（.pgp / .gpg）转换为 ASCII Armored 私钥（P2-05） */
export async function binaryPrivateKeyToArmored(bytes: Uint8Array): Promise<string> {
  const key = await openpgp.readPrivateKey({ binaryKey: bytes });
  return key.armor();
}

export interface ImportedIdentity {
  publicKey: string;
  privateKey: string;
  fingerprint: string;
  name: string;
  email: string;
  hasPassphrase: boolean;
}

/** 判断 OpenPGP.js 异常是否明确源自“口令不符”，避免将密钥损坏或运行时故障误判为口令错误导致自动抹除（P0-01） */
function isOpenPgpWrongPassphraseError(err: unknown): boolean {
  const seen = new Set<unknown>();
  let cur: unknown = err;
  while (cur && typeof cur === "object" && !seen.has(cur)) {
    seen.add(cur);
    const msg = String((cur as { message?: unknown }).message ?? "").toLowerCase();
    if (msg.includes("incorrect key passphrase") || msg.includes("incorrect passphrase")) {
      return true;
    }
    cur = (cur as { cause?: unknown }).cause;
  }
  return false;
}

/** 导入（恢复）身份：解析私钥并验证口令是否正确 */
export async function importIdentity(
  armoredPrivateKey: string,
  passphrase: string,
): Promise<ImportedIdentity> {
  const key = await openpgp.readPrivateKey({ armoredKey: armoredPrivateKey });
  const hasPassphrase = !key.isDecrypted();
  if (hasPassphrase) {
    if (!passphrase) throw new PassphraseMismatchError("该私钥受口令保护，请输入口令");
    try {
      await openpgp.decryptKey({ privateKey: key, passphrase });
    } catch (err) {
      if (isOpenPgpWrongPassphraseError(err)) {
        throw new PassphraseMismatchError("口令错误，无法解锁私钥");
      }
      throw err instanceof Error ? err : new Error("私钥解密失败（数据损坏或运行环境异常）");
    }
  }
  const uid = key.users.find((u) => u.userID)?.userID ?? { name: "", email: "" };
  return {
    publicKey: key.toPublic().armor(),
    privateKey: armoredPrivateKey,
    fingerprint: key.getFingerprint(),
    name: uid.name ?? "",
    email: uid.email ?? "",
    hasPassphrase,
  };
}

/** 纯验证私钥口令并返回局部解密密钥对象，绝不污染全局解锁状态（P0-01, P0-02） */
export async function decryptPrivateKeyLocal(
  privateKeyArmored: string,
  passphrase: string,
): Promise<openpgp.PrivateKey> {
  const key = await openpgp.readPrivateKey({ armoredKey: privateKeyArmored });
  if (!key.isDecrypted()) {
    if (!passphrase) throw new PassphraseMismatchError("口令错误");
    try {
      return await openpgp.decryptKey({ privateKey: key, passphrase });
    } catch (err) {
      if (isOpenPgpWrongPassphraseError(err)) {
        throw new PassphraseMismatchError("口令错误");
      }
      throw err instanceof Error ? err : new Error("私钥解密失败（数据损坏或运行环境异常）");
    }
  }
  return key;
}

/** 仅验证私钥口令是否正确，不改变全局内存状态 */
export async function verifyPassphraseLocal(
  privateKeyArmored: string,
  passphrase: string,
): Promise<void> {
  await decryptPrivateKeyLocal(privateKeyArmored, passphrase);
}

/** 将已通过全链路校验的局部解密密钥提交到全局会话缓存（P0-02, P1-02） */
export function commitUnlockedPrivateKey(decrypted: openpgp.PrivateKey): void {
  unlockedPrivate = decrypted;
  unlockedFingerprint = decrypted.getFingerprint();
}

/** 修改身份口令：先解锁旧口令，再以新口令重新加密私钥包（纯局部对象，不修改全局状态） */
export async function changePassphrase(
  armoredPrivateKey: string,
  oldPass: string,
  newPass: string,
): Promise<string> {
  const key = await openpgp.readPrivateKey({ armoredKey: armoredPrivateKey });
  let decrypted = key;
  if (!key.isDecrypted()) {
    try {
      // 注意：decryptKey 返回新对象，不修改原对象
      decrypted = await openpgp.decryptKey({ privateKey: key, passphrase: oldPass });
    } catch (err) {
      if (isOpenPgpWrongPassphraseError(err)) {
        throw new PassphraseMismatchError("原口令错误");
      }
      throw err instanceof Error ? err : new Error("私钥解密失败（数据损坏或运行环境异常）");
    }
  }
  const reEncrypted = newPass
    ? await openpgp.encryptKey({ privateKey: decrypted, passphrase: newPass })
    : decrypted;
  return reEncrypted.armor();
}

// ---------- 解锁 ----------

export async function unlockIdentity(
  privateKeyArmored: string,
  passphrase: string,
): Promise<void> {
  const decrypted = await decryptPrivateKeyLocal(privateKeyArmored, passphrase);
  commitUnlockedPrivateKey(decrypted);
}

// ---------- 加解密（加密 + 签名 / 解密 + 验签） ----------

export async function encryptFor(
  plaintext: string,
  contactPublicKeyArmored: string,
): Promise<Uint8Array> {
  const signingKey = await requireUnlocked();
  const encryptionKey = await openpgp.readKey({ armoredKey: contactPublicKeyArmored });
  if (encryptionKey.isPrivate()) throw new Error("收件人密钥不能是私钥");
  const message = await openpgp.createMessage({ text: plaintext });
  return openpgp.encrypt({
    message,
    encryptionKeys: encryptionKey,
    signingKeys: signingKey,
    format: "binary",
  });
}

/** 使用临时私钥为另一方公钥加密并签名消息（用于重置后模板历史生成真实密文块与有效签名，P1-04） */
export async function encryptAndSignWithKey(
  plaintext: string,
  recipientPublicKeyArmored: string,
  senderPrivateKey: openpgp.PrivateKey | string,
): Promise<Uint8Array> {
  const signingKey =
    typeof senderPrivateKey === "string"
      ? await openpgp.readPrivateKey({ armoredKey: senderPrivateKey })
      : senderPrivateKey;
  const encryptionKey = await openpgp.readKey({ armoredKey: recipientPublicKeyArmored });
  if (encryptionKey.isPrivate()) throw new Error("收件人密钥不能是私钥");
  const message = await openpgp.createMessage({ text: plaintext });
  return openpgp.encrypt({
    message,
    encryptionKeys: encryptionKey,
    signingKeys: signingKey,
    format: "binary",
  });
}

export interface DecryptResult {
  text: string;
  /** 提供了对方公钥且至少一个签名验证通过 */
  signatureOk: boolean;
  /** 签名者 keyID（用于定位未知联系人） */
  signerKeyId: string | null;
}

export async function decryptFrom(
  binary: Uint8Array,
  verificationPublicKeyArmored?: string | null,
): Promise<DecryptResult> {
  const decryptionKey = await requireUnlocked();
  const message = await openpgp.readMessage({ binaryMessage: binary });
  const verificationKeys = verificationPublicKeyArmored
    ? await openpgp.readKey({ armoredKey: verificationPublicKeyArmored })
    : undefined;
  const result = await openpgp.decrypt({
    message,
    decryptionKeys: decryptionKey,
    verificationKeys,
    format: "utf8",
  });
  const sigs = result.signatures ?? [];
  // openpgp.js 6.x：verified 是 Promise<boolean>，无验签密钥时 reject
  let signatureOk = false;
  if (verificationKeys) {
    for (const s of sigs) {
      try {
        if ((await s.verified) === true) {
          signatureOk = true;
          break;
        }
      } catch {
        // 验证失败，继续检查下一个签名
      }
    }
  }
  const signerKeyId = sigs.length > 0 ? keyIdHex(sigs[0].keyID) : null;
  return { text: String(result.data), signatureOk, signerKeyId };
}

/** 从密文中取出签名者 keyID（不解密），用于把未知密文归到联系人 */
export async function peekSignerKeyId(binary: Uint8Array): Promise<string | null> {
  try {
    const message = await openpgp.readMessage({ binaryMessage: binary });
    const ids = message.getSigningKeyIDs();
    return ids.length > 0 ? keyIdHex(ids[0]) : null;
  } catch {
    return null;
  }
}

// ---------- 网络认证（对中继的挑战签名） ----------

/** 使用已解密的局部私钥对字节数据做分离签名，绝不污染全局解锁态（NEW-P0-03, P0-05） */
export async function signDetachedB64WithKey(data: Uint8Array, signingKey: openpgp.PrivateKey): Promise<string> {
  const message = await openpgp.createMessage({ binary: data });
  const sig = await openpgp.sign({
    message,
    signingKeys: signingKey,
    detached: true,
    format: "binary",
  });
  return bytesToB64(sig as Uint8Array);
}

/** 对字节数据做分离签名（返回二进制 OpenPGP 签名包的 base64） */
export async function signDetachedB64(data: Uint8Array): Promise<string> {
  const signingKey = await requireUnlocked();
  return signDetachedB64WithKey(data, signingKey);
}

export async function signDetachedWithPrivateKeyB64(
  data: Uint8Array,
  armoredPrivateKey: string,
  passphrase = "",
): Promise<string> {
  let key = await openpgp.readPrivateKey({ armoredKey: armoredPrivateKey });
  if (!key.isDecrypted()) {
    key = await openpgp.decryptKey({ privateKey: key, passphrase });
  }
  const message = await openpgp.createMessage({ binary: data });
  const sig = await openpgp.sign({
    message,
    signingKeys: key,
    detached: true,
    format: "binary",
  });
  return bytesToB64(sig as Uint8Array);
}

/** 验证分离签名（含公钥严格校验，拒绝私钥或畸形输入） */
export async function verifyDetachedB64(
  data: Uint8Array,
  sigB64: string,
  armoredPublicKey: string,
): Promise<boolean> {
  try {
    if (/BEGIN PGP PRIVATE KEY BLOCK/i.test(armoredPublicKey)) return false;
    const key = await openpgp.readKey({ armoredKey: armoredPublicKey });
    if (key.isPrivate()) return false;
    const message = await openpgp.createMessage({ binary: data });
    const signature = await openpgp.readSignature({
      binarySignature: b64ToBytes(sigB64),
    });
    const result = await openpgp.verify({ message, verificationKeys: key, signature });
    if (!result.signatures.length) return false;
    return (await result.signatures[0].verified) === true;
  } catch {
    return false;
  }
}

function bytesToB64(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i += 0x8000) {
    bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return btoa(bin);
}

function b64ToBytes(b64: string): Uint8Array {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/** 群组消息：加密给多个收件人（openpgp 原生多收件人支持），并附本人签名 */
export async function encryptForMany(
  plaintext: string,
  contactPublicKeyArmors: string[],
): Promise<Uint8Array> {
  const signingKey = await requireUnlocked();
  if (contactPublicKeyArmors.length === 0) throw new Error("没有可用的收件人公钥");
  const encryptionKeys = await Promise.all(
    contactPublicKeyArmors.map(async (a) => {
      const k = await openpgp.readKey({ armoredKey: a });
      if (k.isPrivate()) throw new Error("收件人密钥不能是私钥");
      return k;
    }),
  );
  const message = await openpgp.createMessage({ text: plaintext });
  return openpgp.encrypt({
    message,
    encryptionKeys,
    signingKeys: signingKey,
    format: "binary",
  });
}

// ---------- 经典 PGP 绑定上下文内文（防跨房间/跨会话重放） ----------

export const PGP_CTX_MAGIC = "PIGEON_CTX_V1";

export interface PgpMessageContext {
  v: 1;
  magic: typeof PGP_CTX_MAGIC;
  text: string;
  ts: number;
  from: string;
  roomId?: string;
  msgId?: string;
  recipients?: string[];
}

export function encodePgpContext(opts: {
  text: string;
  from: string;
  roomId?: string;
  msgId?: string;
  recipients?: string[];
  ts?: number;
}): string {
  const payload: PgpMessageContext = {
    v: 1,
    magic: PGP_CTX_MAGIC,
    text: opts.text,
    ts: opts.ts ?? Date.now(),
    from: opts.from.toLowerCase().replace(/\s/g, ""),
    ...(opts.roomId ? { roomId: opts.roomId } : {}),
    ...(opts.msgId ? { msgId: opts.msgId } : {}),
    ...(opts.recipients
      ? { recipients: [...new Set(opts.recipients.map((f) => f.toLowerCase().replace(/\s/g, "")))].sort() }
      : {}),
  };
  return JSON.stringify(payload);
}

export function decodePgpContext(plaintext: string): { text: string; ctx: PgpMessageContext | null } {
  const trimmed = plaintext.trim();
  if (trimmed.startsWith("{") && trimmed.includes(PGP_CTX_MAGIC)) {
    try {
      const obj = JSON.parse(trimmed) as Partial<PgpMessageContext>;
      if (
        obj.v === 1 &&
        obj.magic === PGP_CTX_MAGIC &&
        typeof obj.text === "string" &&
        typeof obj.from === "string" &&
        (obj.msgId === undefined || (typeof obj.msgId === "string" && obj.msgId.length > 0 && obj.msgId.length <= 128)) &&
        (obj.roomId === undefined || (typeof obj.roomId === "string" && obj.roomId.length <= 256)) &&
        (obj.recipients === undefined ||
          (Array.isArray(obj.recipients) && obj.recipients.every((r) => typeof r === "string" && r.length > 0)))
      ) {
        return { text: obj.text, ctx: obj as PgpMessageContext };
      }
    } catch {
      // 非结构化正文，回落为普通纯文本
    }
  }
  return { text: plaintext, ctx: null };
}

// ---------- 安全码（仿 Signal：双方指纹 → 60 位数字） ----------

async function sha256(data: Uint8Array): Promise<Uint8Array> {
  const digest = await crypto.subtle.digest("SHA-256", data as unknown as ArrayBuffer);
  return new Uint8Array(digest);
}

/** 双方各自显示相同的安全码，当面比对一致即确认密钥未被打包 */
export async function safetyNumber(fprA: string, fprB: string): Promise<string> {
  const a = fprA.toLowerCase().replace(/\s/g, "");
  const b = fprB.toLowerCase().replace(/\s/g, "");
  const [first, second] = [a, b].sort();
  const input = new TextEncoder().encode(first + second);
  const h1 = await sha256(input);
  const h2 = await sha256(h1);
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
