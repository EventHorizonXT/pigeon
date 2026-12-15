// PigeonSeal v2 + 密钥束 + 证书链 + 吊销 + 滚动 全流程测试
import { describe, expect, it } from "vitest";
import {
  buildBundle,
  buildSignedBundle,
  createKeyring,
  dualSign,
  dualVerify,
  findActiveRevocation,
  keyringFingerprint,
  keyringIdentityAnchor,
  issueCert,
  issueRevocation,
  pqFingerprint,
  pqIdentityAnchor,
  rotateKeyring,
  safetyNumberV2,
  unb64,
  verifyBundleIntegrity,
  verifyBundleSelfSig,
  verifyChain,
  type BundleV2,
  type PqKeyring,
} from "../lib/bundle";
import { openSealV2, sealV2, type SealV2 } from "../lib/seal";
import { extractPgpPublicKey, inspectKeyMaterial, makeBundleLookup, parseContactBundle, sealToBytes } from "../lib/km";
import { splitMessageForNetwork } from "../lib/envelope";
import * as pgp from "../lib/pgp";
import * as ed from "@noble/curves/ed25519.js";

interface TestIdentity {
  pgpFpr: string;
  keyring: PqKeyring;
  bundle: BundleV2;
}

function makeIdentity(name: string, pgpFpr: string): TestIdentity {
  const keyring = createKeyring();
  const bundle = buildBundle({
    pgpPublic: `-----BEGIN PGP PUBLIC KEY BLOCK-----\n# ${name} ${pgpFpr}\n-----END PGP PUBLIC KEY BLOCK-----`,
    keyring,
  });
  return { pgpFpr, keyring, bundle };
}

const A = () => makeIdentity("Alice", "a".repeat(40));
const B = () => makeIdentity("Bob", "b".repeat(40));
const C = () => makeIdentity("Carol", "c".repeat(40));

describe("密钥束 v2", () => {
  it("自签名验证通过；任何字段篡改即失败", () => {
    const a = A();
    expect(verifyBundleSelfSig(a.bundle)).toBe(true);
    const tampered: BundleV2 = { ...a.bundle, kemPk: a.bundle.kemPk.slice(0, -4) + "AAAA" };
    expect(verifyBundleSelfSig(tampered)).toBe(false);
    const tampered2: BundleV2 = { ...a.bundle, pgp: a.bundle.pgp.replace("Alice", "Mallory") };
    expect(verifyBundleSelfSig(tampered2)).toBe(false);
  });

  it("pqFpr 随公钥变化而变化", () => {
    const a = A();
    const fpr1 = keyringFingerprint(a.keyring);
    const rotated = rotateKeyring(a.keyring);
    const fpr2 = keyringFingerprint(rotated);
    expect(fpr1).not.toBe(fpr2); // 预钥滚动 → 锚随新封装钥更新
    // ML-DSA 锚稳定：滚动后 mldsaPk 不变
    expect(rotated.mldsaPk).toBe(a.keyring.mldsaPk);
  });
});

describe("PigeonSeal v2 密封/开封", () => {
  it("单收件人：加密往返 + 双签验证", () => {
    const a = A();
    const b = B();
    const seal = sealV2("你好，抗量子世界", { fpr: a.pgpFpr, keyring: a.keyring }, [
      { fpr: b.pgpFpr, bundle: b.bundle },
    ]);
    const r = openSealV2(seal, { fpr: b.pgpFpr, keyring: b.keyring }, { edPk: a.bundle.edPk, mldsaPk: a.bundle.mldsaPk });
    expect(r.text).toBe("你好，抗量子世界");
    expect(r.sigOk).toBe(true);
    expect(r.viaRetiringKey).toBe(false);
  });

  it("多收件人：每人独立封装，第三方无法解封", () => {
    const a = A();
    const b = B();
    const c = C();
    const seal = sealV2("群发消息", { fpr: a.pgpFpr, keyring: a.keyring }, [
      { fpr: b.pgpFpr, bundle: b.bundle },
      { fpr: c.pgpFpr, bundle: c.bundle },
    ]);
    expect(openSealV2(seal, { fpr: b.pgpFpr, keyring: b.keyring }, { edPk: a.bundle.edPk, mldsaPk: a.bundle.mldsaPk }).text).toBe("群发消息");
    expect(openSealV2(seal, { fpr: c.pgpFpr, keyring: c.keyring }, { edPk: a.bundle.edPk, mldsaPk: a.bundle.mldsaPk }).text).toBe("群发消息");
    const mallory = C();
    expect(() =>
      openSealV2(seal, { fpr: mallory.pgpFpr, keyring: mallory.keyring }, { edPk: a.bundle.edPk, mldsaPk: a.bundle.mldsaPk }),
    ).toThrow();
  });

  it("篡改密文 → 解封失败或验签失败", () => {
    const a = A();
    const b = B();
    const seal = sealV2("机密", { fpr: a.pgpFpr, keyring: a.keyring }, [{ fpr: b.pgpFpr, bundle: b.bundle }]);
    const tampered: SealV2 = { ...seal, ct: seal.ct.slice(0, -8) + "AAAAAAAA" };
    expect(() =>
      openSealV2(tampered, { fpr: b.pgpFpr, keyring: b.keyring }, { edPk: a.bundle.edPk, mldsaPk: a.bundle.mldsaPk }),
    ).toThrow();
    // 签名覆盖头部 → 篡改后即使能解开也无法通过验签
    const tamperedSigs = { ...seal, sigs: { ...seal.sigs, ed: seal.sigs.ed.slice(0, -4) + "AAAA" } };
    const r = openSealV2(tamperedSigs, { fpr: b.pgpFpr, keyring: b.keyring }, { edPk: a.bundle.edPk, mldsaPk: a.bundle.mldsaPk });
    expect(r.sigOk).toBe(false);
  });

  it("密钥滚动：新钥密封、旧钥宽限期内仍可解密；bundle 传播被接受", () => {
    const a = A();
    const b = B();
    // B 滚动封装钥
    const rotated = rotateKeyring(b.keyring);
    const newBundle = buildBundle({ pgpPublic: b.bundle.pgp, keyring: rotated });
    // A 用 B 的新 bundle 密封
    const seal = sealV2("滚动后消息", { fpr: a.pgpFpr, keyring: a.keyring }, [
      { fpr: b.pgpFpr, bundle: newBundle },
    ]);
    // B 用新钥解封
    const r1 = openSealV2(seal, { fpr: b.pgpFpr, keyring: rotated }, { edPk: a.bundle.edPk, mldsaPk: a.bundle.mldsaPk });
    expect(r1.text).toBe("滚动后消息");
    // B 用含宽限期旧钥的完整密钥环也能解（旧消息场景）
    const r2 = openSealV2(seal, { fpr: b.pgpFpr, keyring: rotated }, { edPk: a.bundle.edPk, mldsaPk: a.bundle.mldsaPk });
    expect(r2.text).toBe("滚动后消息");
    // A 用旧 bundle 密封的消息，B（已滚动）靠 retiring 宽限钥解密
    const oldSeal = sealV2("滚动前消息", { fpr: a.pgpFpr, keyring: a.keyring }, [{ fpr: b.pgpFpr, bundle: b.bundle }]);
    const r3 = openSealV2(oldSeal, { fpr: b.pgpFpr, keyring: rotated }, { edPk: a.bundle.edPk, mldsaPk: a.bundle.mldsaPk });
    expect(r3.text).toBe("滚动前消息");
    expect(r3.viaRetiringKey).toBe(true);
    // 发送者 bundle 传播：seal.sb 携带 A 的新 bundle，接收方验证后接受
    const aRotated = rotateKeyring(a.keyring);
    const aNewBundle = buildBundle({ pgpPublic: a.bundle.pgp, keyring: aRotated });
    const sealWithSb = sealV2("带滚动传播", { fpr: a.pgpFpr, keyring: aRotated }, [{ fpr: b.pgpFpr, bundle: newBundle }], {
      bundle: aNewBundle,
    });
    const r4 = openSealV2(sealWithSb, { fpr: b.pgpFpr, keyring: rotated }, { edPk: a.bundle.edPk, mldsaPk: a.bundle.mldsaPk });
    expect(r4.bundleUpdated).toBe(true);
  });
});

describe("证书链（上下级信任）", () => {
  it("root → admin → member 链验证通过；同级无链不通过", () => {
    const root = A();
    const admin = B();
    const member = C();
    const rootCert = issueCert(
      { keys: { edSk: unb64(root.keyring.edSk), pqSk: unb64(root.keyring.mldsaSk) }, issuerFpr: root.pgpFpr },
      { org: "测试组织", subject: root.pgpFpr, subjectPq: root.bundle.pqFpr, role: "root", days: 365 },
    );
    const adminCert = issueCert(
      { keys: { edSk: unb64(root.keyring.edSk), pqSk: unb64(root.keyring.mldsaSk) }, issuerFpr: root.pgpFpr },
      { org: "测试组织", subject: admin.pgpFpr, subjectPq: admin.bundle.pqFpr, role: "admin", days: 180 },
    );
    const memberCert = issueCert(
      { keys: { edSk: unb64(admin.keyring.edSk), pqSk: unb64(admin.keyring.mldsaSk) }, issuerFpr: admin.pgpFpr },
      { org: "测试组织", subject: member.pgpFpr, subjectPq: member.bundle.pqFpr, role: "member", days: 90 },
    );
    const certs = [rootCert, adminCert, memberCert];
    const lookup = (fpr: string) => {
      if (fpr === root.pgpFpr) return { edPk: unb64(root.bundle.edPk), pqPk: unb64(root.bundle.mldsaPk) };
      if (fpr === admin.pgpFpr) return { edPk: unb64(admin.bundle.edPk), pqPk: unb64(admin.bundle.mldsaPk) };
      if (fpr === member.pgpFpr) return { edPk: unb64(member.bundle.edPk), pqPk: unb64(member.bundle.mldsaPk) };
      return null;
    };
    const r = verifyChain(certs, member.pgpFpr, lookup);
    expect(r.ok).toBe(true);
    expect(r.role).toBe("member");
    expect(r.org).toBe("测试组织");

    // admin 链
    expect(verifyChain(certs, admin.pgpFpr, lookup).role).toBe("admin");
    // 未知主体
    expect(verifyChain(certs, "d".repeat(40), lookup).ok).toBe(false);
  });

  it("证书过期后失效", () => {
    const root = A();
    const subject = B();
    const cert = issueCert(
      { keys: { edSk: unb64(root.keyring.edSk), pqSk: unb64(root.keyring.mldsaSk) }, issuerFpr: root.pgpFpr },
      { org: "测试组织", subject: subject.pgpFpr, subjectPq: subject.bundle.pqFpr, role: "member", days: 1 },
    );
    const future = Date.now() + 2 * 86400_000;
    const r = verifyChain([cert], subject.pgpFpr, () => ({
      edPk: unb64(root.bundle.edPk),
      pqPk: unb64(root.bundle.mldsaPk),
    }), future);
    expect(r.ok).toBe(false);
    expect(r.reason).toBe("证书不在有效期");
  });

  it("被篡改的证书（伪造签发者）验证失败 — 防中间人核心", () => {
    const root = A();
    const victim = B();
    const mallory = C();
    // Mallory 试图给自己签一张 victim 身份的证书 —— 但没有 root 私钥，签名验证必然失败
    const forged = issueCert(
      { keys: { edSk: unb64(mallory.keyring.edSk), pqSk: unb64(mallory.keyring.mldsaSk) }, issuerFpr: root.pgpFpr },
      { org: "测试组织", subject: victim.pgpFpr, subjectPq: victim.bundle.pqFpr, role: "member", days: 365 },
    );
    const r = verifyChain([forged], victim.pgpFpr, (fpr) =>
      fpr === root.pgpFpr ? { edPk: unb64(root.bundle.edPk), pqPk: unb64(root.bundle.mldsaPk) } : null,
    );
    expect(r.ok).toBe(false);
  });
});

describe("吊销", () => {
  it("同组织上级吊销下级：声明双签+证书链授权验证生效；无权限/跨组织/伪造全部拒绝", () => {
    const root = A();
    const member = B();
    const mallory = C();
    const rootCert = issueCert(
      { keys: { edSk: unb64(root.keyring.edSk), pqSk: unb64(root.keyring.mldsaSk) }, issuerFpr: root.pgpFpr },
      { org: "测试组织", subject: root.pgpFpr, subjectPq: keyringIdentityAnchor(root.keyring), role: "root", days: 365 },
    );
    const memberCert = issueCert(
      { keys: { edSk: unb64(root.keyring.edSk), pqSk: unb64(root.keyring.mldsaSk) }, issuerFpr: root.pgpFpr },
      { org: "测试组织", subject: member.pgpFpr, subjectPq: keyringIdentityAnchor(member.keyring), role: "member", days: 365 },
    );
    const otherRootCert = issueCert(
      { keys: { edSk: unb64(mallory.keyring.edSk), pqSk: unb64(mallory.keyring.mldsaSk) }, issuerFpr: mallory.pgpFpr },
      { org: "敌对组织", subject: mallory.pgpFpr, subjectPq: keyringIdentityAnchor(mallory.keyring), role: "root", days: 365 },
    );
    const certs = [rootCert, memberCert, otherRootCert];
    const lookup = makeBundleLookup([
      { fpr: root.pgpFpr, bundle: root.bundle },
      { fpr: member.pgpFpr, bundle: member.bundle },
      { fpr: mallory.pgpFpr, bundle: mallory.bundle },
    ]);

    const rev = issueRevocation(
      { keys: { edSk: unb64(root.keyring.edSk), pqSk: unb64(root.keyring.mldsaSk) }, issuerFpr: root.pgpFpr },
      { subject: member.pgpFpr, reason: "离职" },
    );
    // 无 certs 时 fail-closed：非本人吊销被拒绝
    expect(findActiveRevocation([rev], member.pgpFpr, lookup)).toBeNull();
    // 提供同组织合法证书链时通过
    expect(findActiveRevocation([rev], member.pgpFpr, lookup, { certs })?.reason).toBe("离职");

    // 跨组织 root 企图吊销 member → 拒绝
    const crossOrgRev = issueRevocation(
      { keys: { edSk: unb64(mallory.keyring.edSk), pqSk: unb64(mallory.keyring.mldsaSk) }, issuerFpr: mallory.pgpFpr },
      { subject: member.pgpFpr, reason: "跨组织攻击" },
    );
    expect(findActiveRevocation([crossOrgRev], member.pgpFpr, lookup, { certs })).toBeNull();

    // 下级 member 企图吊销上级 root → 拒绝
    const reverseRev = issueRevocation(
      { keys: { edSk: unb64(member.keyring.edSk), pqSk: unb64(member.keyring.mldsaSk) }, issuerFpr: member.pgpFpr },
      { subject: root.pgpFpr, reason: "越权吊销" },
    );
    expect(findActiveRevocation([reverseRev], root.pgpFpr, lookup, { certs })).toBeNull();

    // 本人自吊销（无需 certs）→ 通过
    const selfRev = issueRevocation(
      { keys: { edSk: unb64(member.keyring.edSk), pqSk: unb64(member.keyring.mldsaSk) }, issuerFpr: member.pgpFpr },
      { subject: member.pgpFpr, reason: "设备遗失" },
    );
    expect(findActiveRevocation([selfRev], member.pgpFpr, lookup)?.reason).toBe("设备遗失");

    // 他人伪造的吊销无效
    const fake = issueRevocation(
      { keys: { edSk: unb64(mallory.keyring.edSk), pqSk: unb64(mallory.keyring.mldsaSk) }, issuerFpr: root.pgpFpr },
      { subject: member.pgpFpr, reason: "伪造" },
    );
    expect(findActiveRevocation([fake], member.pgpFpr, lookup, { certs })).toBeNull();
  });
});

describe("安全回归：P0-2/P0-3/P0-4/P1-11/P1-14/P1-6", () => {
  it("P0-2: PGP↔PQ 双向交叉签名校验 + 拒绝私钥与未绑定束", async () => {
    const k = await pgp.generateIdentity({ name: "BindUser", email: "b@x.com", curve: "curve25519" });
    const kr = createKeyring();
    const signed = await buildSignedBundle(
      { pgpPublic: k.publicKey, pgpFpr: k.fingerprint, keyring: kr },
      (data) => pgp.signDetachedWithPrivateKeyB64(data, k.privateKey, ""),
    );
    const ok = await verifyBundleIntegrity(signed, { expectedFpr: k.fingerprint, requirePgpSig: true });
    expect(ok.ok).toBe(true);
    expect(ok.hasPgpSig).toBe(true);
    expect(ok.pgpFpr).toBe(k.fingerprint.toLowerCase());

    // 缺少 pgpSig 在强制模式下被拒绝
    const unsigned = buildBundle({ pgpPublic: k.publicKey, pgpFpr: k.fingerprint, keyring: kr });
    const noSig = await verifyBundleIntegrity(unsigned, { expectedFpr: k.fingerprint, requirePgpSig: true });
    expect(noSig.ok).toBe(false);

    // 声明指纹与公钥不符被拒绝
    const wrongFpr = await verifyBundleIntegrity(signed, { expectedFpr: "f".repeat(40), requirePgpSig: true });
    expect(wrongFpr.ok).toBe(false);

    // 传入私钥块必须被 inspectPublicKey 与 verifyBundleSelfSig 拒绝
    await expect(pgp.inspectPublicKey(k.privateKey)).rejects.toThrow();
    const privBundle = buildBundle({ pgpPublic: k.privateKey, keyring: kr });
    expect(verifyBundleSelfSig(privBundle)).toBe(false);
  }, 30000);

  it("P0-3 & P0-4 & P1-14: sbHash 防篡改、上下文防跨房间重放、代次防回滚、过期宽限钥拒绝与连续轮换保留", () => {
    const a = A();
    const b = B();
    const now = Date.now();
    // 连续轮换 2 次：epoch1 -> epoch2 -> epoch3
    const bRot1 = rotateKeyring(b.keyring, 14, now);
    const bRot2 = rotateKeyring(bRot1, 14, now + 1000);
    expect(bRot2.gen).toBe(3);
    expect(bRot2.kemRetiringList?.length).toBe(2);
    // 身份锚在轮换后保持稳定，安全码不变
    expect(keyringIdentityAnchor(bRot2)).toBe(keyringIdentityAnchor(b.keyring));

    // 用最初 epoch1 密封的消息，在连续轮换 2 次后宽限期内仍可解密
    const sealOld = sealV2("epoch1 消息", { fpr: a.pgpFpr, keyring: a.keyring }, [{ fpr: b.pgpFpr, bundle: b.bundle }], {
      bundle: a.bundle,
      ctx: { roomId: "room:alpha", msgId: "MSG00001", recipients: [b.pgpFpr] },
    });
    const rValid = openSealV2(
      sealOld,
      { fpr: b.pgpFpr, keyring: bRot2 },
      { edPk: a.bundle.edPk, mldsaPk: a.bundle.mldsaPk },
      { now: now + 5000, expectedFrom: a.pgpFpr, expectedRoomId: "room:alpha", expectedMsgId: "MSG00001" },
    );
    expect(rValid.text).toBe("epoch1 消息");
    expect(rValid.viaRetiringKey).toBe(true);
    expect(rValid.sigOk).toBe(true);
    expect(rValid.contextOk).toBe(true);
    expect(rValid.sbAuthentic).toBe(true);

    // 宽限期过期后拒绝解密
    expect(() =>
      openSealV2(
        sealOld,
        { fpr: b.pgpFpr, keyring: bRot2 },
        { edPk: a.bundle.edPk, mldsaPk: a.bundle.mldsaPk },
        { now: now + 15 * 86400_000 },
      ),
    ).toThrow();

    // 跨房间重放：expectedRoomId 不匹配 → contextOk=false
    const rCrossRoom = openSealV2(
      sealOld,
      { fpr: b.pgpFpr, keyring: bRot2 },
      { edPk: a.bundle.edPk, mldsaPk: a.bundle.mldsaPk },
      { now: now + 5000, expectedRoomId: "room:beta" },
    );
    expect(rCrossRoom.contextOk).toBe(false);

    // 事后替换 sb（哪怕是同一发送者的另一份自签 bundle）→ sbHash 不匹配，bundleUpdated=false
    const aRot = rotateKeyring(a.keyring);
    const aBundle2 = buildBundle({ pgpPublic: a.bundle.pgp, keyring: aRot });
    const tamperedSb: SealV2 = { ...sealOld, sb: aBundle2 };
    const rTamperedSb = openSealV2(
      tamperedSb,
      { fpr: b.pgpFpr, keyring: bRot2 },
      { edPk: a.bundle.edPk, mldsaPk: a.bundle.mldsaPk },
      { now: now + 5000 },
    );
    expect(rTamperedSb.sbAuthentic).toBe(false);
    expect(rTamperedSb.bundleUpdated).toBe(false);

    // 代次回滚防护：若当前已接受 gen=2，收到 gen=1 的合法签名消息，bundleUpdated 必须为 false
    const rRollback = openSealV2(
      sealOld,
      { fpr: b.pgpFpr, keyring: bRot2 },
      { edPk: a.bundle.edPk, mldsaPk: a.bundle.mldsaPk },
      { now: now + 5000, currentSenderBundleGen: 2 },
    );
    expect(rRollback.bundleUpdated).toBe(false);
  });

  it("P0-4: 证书链严查跨组织、角色越权、自签非根与 subjectPq 绑定", () => {
    const root = A();
    const admin = B();
    const member = C();
    const lookup = makeBundleLookup([
      { fpr: root.pgpFpr, bundle: root.bundle },
      { fpr: admin.pgpFpr, bundle: admin.bundle },
      { fpr: member.pgpFpr, bundle: member.bundle },
    ]);

    // admin 自签试图伪充终止节点 → 拒绝
    const selfAdmin = issueCert(
      { keys: { edSk: unb64(admin.keyring.edSk), pqSk: unb64(admin.keyring.mldsaSk) }, issuerFpr: admin.pgpFpr },
      { org: "OrgA", subject: admin.pgpFpr, subjectPq: pqIdentityAnchor(admin.bundle), role: "admin" },
    );
    expect(verifyChain([selfAdmin], admin.pgpFpr, lookup).ok).toBe(false);

    // 跨组织链（root 是 OrgA，admin 证书写 OrgB）→ 拒绝
    const rootCert = issueCert(
      { keys: { edSk: unb64(root.keyring.edSk), pqSk: unb64(root.keyring.mldsaSk) }, issuerFpr: root.pgpFpr },
      { org: "OrgA", subject: root.pgpFpr, subjectPq: pqIdentityAnchor(root.bundle), role: "root" },
    );
    const badOrgAdmin = issueCert(
      { keys: { edSk: unb64(root.keyring.edSk), pqSk: unb64(root.keyring.mldsaSk) }, issuerFpr: root.pgpFpr },
      { org: "OrgB", subject: admin.pgpFpr, subjectPq: pqIdentityAnchor(admin.bundle), role: "admin" },
    );
    expect(verifyChain([rootCert, badOrgAdmin], admin.pgpFpr, lookup).ok).toBe(false);

    // subjectPq 与真实公钥锚不匹配 → 拒绝
    const badSubjectPq = issueCert(
      { keys: { edSk: unb64(root.keyring.edSk), pqSk: unb64(root.keyring.mldsaSk) }, issuerFpr: root.pgpFpr },
      { org: "OrgA", subject: member.pgpFpr, subjectPq: "0".repeat(64), role: "member" },
    );
    expect(verifyChain([rootCert, badSubjectPq], member.pgpFpr, lookup).ok).toBe(false);

    // trustedRoots 限制：非信任根拒绝，信任根通过
    const validMember = issueCert(
      { keys: { edSk: unb64(root.keyring.edSk), pqSk: unb64(root.keyring.mldsaSk) }, issuerFpr: root.pgpFpr },
      { org: "OrgA", subject: member.pgpFpr, subjectPq: pqIdentityAnchor(member.bundle), role: "member" },
    );
    expect(verifyChain([rootCert, validMember], member.pgpFpr, lookup, Date.now(), { trustedRoots: new Set(["f".repeat(40)]) }).ok).toBe(false);
    expect(verifyChain([rootCert, validMember], member.pgpFpr, lookup, Date.now(), { trustedRoots: new Set([root.pgpFpr]) }).ok).toBe(true);
  });

  it("P1-11: 键序无关解析 BundleV2，提取 PGP 公钥，拒绝畸形 JSON 降级", () => {
    const a = A();
    // 打乱 JSON 键序（v 不在第一位）
    const reordered = JSON.stringify({
      pgp: a.bundle.pgp,
      edPk: a.bundle.edPk,
      mldsaPk: a.bundle.mldsaPk,
      kemPk: a.bundle.kemPk,
      xPk: a.bundle.xPk,
      kemPrevPk: a.bundle.kemPrevPk,
      xPrevPk: a.bundle.xPrevPk,
      pqFpr: a.bundle.pqFpr,
      pqAnchor: a.bundle.pqAnchor,
      gen: a.bundle.gen,
      certs: a.bundle.certs,
      revocations: a.bundle.revocations,
      sigs: a.bundle.sigs,
      v: 2,
    });
    expect(reordered.startsWith('{"v":2')).toBe(false);
    expect(parseContactBundle({ publicKey: reordered })?.pqFpr).toBe(a.bundle.pqFpr);
    expect(extractPgpPublicKey(reordered)).toBe(a.bundle.pgp);

    // 篡改后的 JSON 束必须判为 invalid，绝不回落为 v1
    const broken = JSON.stringify({ ...a.bundle, kemPk: "broken" });
    expect(inspectKeyMaterial(broken).kind).toBe("invalid");
    expect(extractPgpPublicKey(broken)).toBeNull();
  });

  it("P1-6: 128 人群 PQ 密封消息通过网络自动分块适配默认预算", () => {
    const sender = A();
    const recipients = Array.from({ length: 127 }, (_, i) => {
      const m = makeIdentity(`M${i}`, i.toString(16).padStart(40, "0"));
      return { fpr: m.pgpFpr, bundle: m.bundle };
    });
    const seal = sealV2("全员通知：128人群消息测试", { fpr: sender.pgpFpr, keyring: sender.keyring }, recipients, {
      bundle: sender.bundle,
    });
    const bytes = sealToBytes(seal);
    const limits = { maxBlocks: 512, maxBlockBytes: 16384, maxBodyBytes: 2_097_152 };
    const blocks = splitMessageForNetwork(bytes, limits, { preferredChunkSize: 1200 });
    expect(blocks.length).toBeLessThanOrEqual(limits.maxBlocks);
    const enc = new TextEncoder();
    for (const blk of blocks) {
      expect(enc.encode(blk.text).byteLength).toBeLessThanOrEqual(limits.maxBlockBytes);
    }
  }, 60000);
});

describe("安全码 v2", () => {
  it("双方一致、顺序无关、密钥不同则不同", async () => {
    const a = A();
    const b = B();
    const c = C();
    const ab = await safetyNumberV2({ pgpFpr: a.pgpFpr, pqFpr: a.bundle.pqFpr }, { pgpFpr: b.pgpFpr, pqFpr: b.bundle.pqFpr });
    const ba = await safetyNumberV2({ pgpFpr: b.pgpFpr, pqFpr: b.bundle.pqFpr }, { pgpFpr: a.pgpFpr, pqFpr: a.bundle.pqFpr });
    expect(ab).toBe(ba);
    expect(ab).toMatch(/^(\d{5} ){11}\d{5}$/);
    const ac = await safetyNumberV2({ pgpFpr: a.pgpFpr, pqFpr: a.bundle.pqFpr }, { pgpFpr: c.pgpFpr, pqFpr: c.bundle.pqFpr });
    expect(ac).not.toBe(ab);
  });
});

describe("双签 AND 组合", () => {
  it("任一侧签名无效即整体失败", () => {
    const a = A();
    const keys = { edSk: unb64(a.keyring.edSk), pqSk: unb64(a.keyring.mldsaSk) };
    const msg = new TextEncoder().encode("msg");
    const sigs = dualSign(keys, msg);
    const edPk = ed.ed25519.getPublicKey(keys.edSk);
    const pqPk = unb64(a.keyring.mldsaPk);
    expect(dualVerify(edPk, pqPk, msg, sigs)).toBe(true);
    // 损坏 PQ 签名 → 整体失败
    expect(dualVerify(edPk, pqPk, msg, { ed: sigs.ed, pq: sigs.pq.slice(0, -4) + "AAAA" })).toBe(false);
  });
});
