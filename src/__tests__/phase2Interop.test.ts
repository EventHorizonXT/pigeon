import { afterEach, describe, expect, it, vi } from "vitest";
import tsPhase2VectorsJson from "../../pigeon-core/fixtures/ts_phase2_vectors.json";
import rustPhase2VectorsJson from "../../pigeon-core/fixtures/rust_phase2_vectors.json";
import {
  activeRetiringEpochs,
  b64,
  buildBundle,
  bundleCanonicalHash,
  bundlePgpBindingPayload,
  canonicalJson,
  createKeyring,
  dualSign,
  findActiveRevocation,
  isAuthorizedRevoker,
  issueCert,
  issueRevocation,
  KeyringCorruptedError,
  KeyringPassphraseError,
  keyringFingerprint,
  keyringIdentityAnchor,
  MAX_KEYRING_PLAINTEXT_BYTES,
  MAX_KEYRING_STORED_BYTES,
  normalizeFpr,
  pqFingerprint,
  pqIdentityAnchor,
  protectKeyring,
  protectKeyringWebCrypto,
  rotateKeyring,
  safetyNumberV2,
  unb64,
  unprotectKeyring,
  unprotectKeyringWebCrypto,
  validatePqKeyringStructure,
  verifyBundleSelfSig,
  verifyCert,
  verifyChain,
  type BundleV2,
  type Cert,
  type ChainLookupKey,
  type PqKeyring,
  type Revocation,
} from "../lib/bundle";
import { createMockTauriDb } from "./mockTauriDb";
import { extractPgpPublicKey, inspectKeyMaterial, isSealV2, parseSeal, sealToBytes } from "../lib/km";
import { extractSenderBundle, openSealV2, sealV2, type SealV2 } from "../lib/seal";

interface CanonicalJsonCase {
  name: string;
  input: unknown;
  expected: string;
}

interface IdentityFixture {
  fpr: string;
  keyring: PqKeyring;
  bundle: BundleV2;
  pgpBindingPayloadHex: string;
  bundleCanonicalHash: string;
  pqAnchor: string;
  pqFpr: string;
}

interface SealEntryFixture {
  seal: SealV2;
  bytesB64: string;
  plaintext: string;
  ts: number;
  roomId?: string;
  msgId?: string;
}

interface Phase2Fixture {
  producer: string;
  nowMs: number;
  canonicalJson: CanonicalJsonCase[];
  identities: {
    root: IdentityFixture;
    admin: IdentityFixture;
    member: IdentityFixture;
    otherOrgRoot: IdentityFixture;
    otherOrgAdmin: IdentityFixture;
  };
  extraFieldBundle: {
    raw: Record<string, unknown>;
    canonicalHash: string;
  };
  halfwayBundles: Array<{
    raw: Record<string, unknown>;
    canonicalHash: string;
  }>;
  rotation: {
    beforeKeyring: PqKeyring;
    afterKeyring: PqKeyring;
    rotatedAtMs: number;
    graceDays: number;
    withinGraceMs: number;
    afterGraceMs: number;
    afterBundle: BundleV2;
  };
  certs: {
    rootCert: Cert;
    adminCert: Cert;
    memberCert: Cert;
    otherOrgRootCert: Cert;
    otherOrgAdminCert: Cert;
  };
  revocations: {
    selfMember: Revocation;
    adminRevokesMember: Revocation;
    rootRevokesAdmin: Revocation;
    memberRevokesAdmin: Revocation;
    otherOrgAdminRevokesMember: Revocation;
  };
  safetyNumber: {
    aPgp: string;
    aPq: string;
    bPgp: string;
    bPq: string;
    expected: string;
  };
  keyringProtection: {
    passphrase: string;
    iters: number;
    encrypted: string;
    plaintext: string;
  };
  seals: {
    singleNoCtx: SealEntryFixture;
    multiWithCtxAndSb: SealEntryFixture;
    forRetiringKey: SealEntryFixture;
  };
}

function getNodeEnv(name: string): string | undefined {
  const proc = (globalThis as { process?: { env?: Record<string, string | undefined> } }).process;
  return proc?.env?.[name];
}

async function writeFixtureFile(relPath: string, content: string): Promise<void> {
  const fsMod = (await import(/* @vite-ignore */ `${"node:"}fs`)) as {
    writeFileSync: (path: string, data: string, encoding: string) => void;
  };
  const pathMod = (await import(/* @vite-ignore */ `${"node:"}path`)) as {
    resolve: (...segments: string[]) => string;
  };
  const proc = (globalThis as { process?: { cwd?: () => string } }).process;
  const target = pathMod.resolve(proc?.cwd?.() ?? ".", relPath);
  fsMod.writeFileSync(target, content, "utf8");
}

function toHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function makeIdentity(label: string, fpr: string): IdentityFixture {
  const keyring = createKeyring();
  const pgpPublic = `-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nMOCK-PGP-${label}\n-----END PGP PUBLIC KEY BLOCK-----`;
  const pgpSig = b64(new TextEncoder().encode(`mock-pgp-sig-${label}`));
  const bundle = buildBundle({
    pgpPublic,
    pgpFpr: fpr,
    pgpSig,
    gen: 1,
    keyring,
    certs: [],
    revocations: [],
  });
  const payload = bundlePgpBindingPayload({
    v: bundle.v,
    pgpFpr: fpr,
    edPk: bundle.edPk,
    mldsaPk: bundle.mldsaPk,
    kemPk: bundle.kemPk,
    xPk: bundle.xPk,
    gen: bundle.gen ?? 1,
  });
  return {
    fpr: normalizeFpr(fpr),
    keyring,
    bundle,
    pgpBindingPayloadHex: toHex(payload),
    bundleCanonicalHash: bundleCanonicalHash(bundle),
    pqAnchor: keyringIdentityAnchor(keyring),
    pqFpr: keyringFingerprint(keyring),
  };
}

async function generateTsPhase2Fixture(): Promise<Phase2Fixture> {
  const nowMs = 1_734_400_000_000;
  const dateSpy = vi.spyOn(Date, "now");
  try {
    dateSpy.mockReturnValue(nowMs);
    const root = makeIdentity("ROOT", "1111111111111111111111111111111111111111");
    dateSpy.mockReturnValue(nowMs + 10);
    const admin = makeIdentity("ADMIN", "2222222222222222222222222222222222222222");
    dateSpy.mockReturnValue(nowMs + 20);
    const member = makeIdentity("MEMBER", "3333333333333333333333333333333333333333");
    dateSpy.mockReturnValue(nowMs + 30);
    const otherOrgRoot = makeIdentity("OTHER-ROOT", "4444444444444444444444444444444444444444");
    dateSpy.mockReturnValue(nowMs + 40);
    const otherOrgAdmin = makeIdentity("OTHER-ADMIN", "5555555555555555555555555555555555555555");

    const canonicalInputs: Array<[string, unknown]> = [
      ["ascii_nested_arrays", { z: 1, a: [true, null, "hi", { b: 2, a: 3 }], m: "" }],
      ["cjk_and_escapes", { 中文: 'quote"backslash\\newline\ntab\tcr\rctrl\u0000\u001f', alpha: "密鸽 Phase 2" }],
      [
        "utf16_surrogate_vs_bmp_order",
        {
          "\uFF00": "fullwidth-ff00",
          "\uE000": "pua-e000",
          "\u{1F600}": "emoji-d83d-de00",
          "\uD7FF": "bmp-d7ff",
          a: "ascii-a",
        },
      ],
      [
        "integral_floats_and_numbers",
        {
          zero: 0,
          neg: -42,
          float: 3.5,
          bigSafe: 9007199254740991,
          tinySci: 1e-7,
          minFixed: 1e-6,
          subFixed: 1e-5,
          tenth: 0.1,
          nearOne: 0.9999999999999999,
          e15: 1e15,
          e16: 1e16,
          e17: 1e17,
          e20: 1e20,
          e21: 1e21,
          twoPow53: 9007199254740992,
          negMinFixed: -1e-6,
          negE20: -1e20,
          negE21: -1e21,
          fracSmall: 1.23456789e-6,
          fracLarge: 1.23456789e20,
          minSubnormal: 5e-324,
          maxVal: 1.7976931348623157e308,
          halfwayA: 1424953923781206.25,
          halfwayB: 1000000000000000.25,
          halfwayNeg: -1424953923781206.25,
        },
      ],
    ];
    const canonicalCases = canonicalInputs.map(([name, input]) => ({
      name,
      input,
      expected: canonicalJson(input),
    }));

    // Bundle with extra unknown JSON fields + JCS numeric metadata signed over canonical base (P1-02)
    const { sigs: _omit, ...rootBase } = root.bundle;
    const extraBase: Record<string, unknown> = {
      ...rootBase,
      xCustomTag: "phase2-ext-field",
      xMeta: { b: 2, a: 1 },
      resolution: 1e-6,
      units: 1e20,
    };
    const rootSignKeys = { edSk: unb64(root.keyring.edSk), pqSk: unb64(root.keyring.mldsaSk) };
    const extraSigs = dualSign(rootSignKeys, new TextEncoder().encode(canonicalJson(extraBase)));
    const extraRaw = { ...extraBase, sigs: extraSigs };
    const extraHash = bundleCanonicalHash(extraRaw as unknown as BundleV2);

    // P1-02: Signed bundles with halfway binary64 decimal tie-to-even values
    const halfwayBundles = [1424953923781206.25, 1000000000000000.25].map((units) => {
      const base: Record<string, unknown> = { ...rootBase, units };
      const sigs = dualSign(rootSignKeys, new TextEncoder().encode(canonicalJson(base)));
      const raw = { ...base, sigs };
      return { raw, canonicalHash: bundleCanonicalHash(raw as unknown as BundleV2) };
    });

    // Rotation on member
    const rotatedAtMs = nowMs + 5_000;
    const graceDays = 14;
    const afterKeyring = rotateKeyring(member.keyring, graceDays, rotatedAtMs);
    const afterBundle = buildBundle({
      pgpPublic: member.bundle.pgp,
      pgpFpr: member.fpr,
      pgpSig: member.bundle.pgpSig,
      keyring: afterKeyring,
      certs: [],
      revocations: [],
    });

    // Cert hierarchy
    const adminSignKeys = { edSk: unb64(admin.keyring.edSk), pqSk: unb64(admin.keyring.mldsaSk) };
    const memberSignKeys = { edSk: unb64(member.keyring.edSk), pqSk: unb64(member.keyring.mldsaSk) };
    const otherRootSignKeys = { edSk: unb64(otherOrgRoot.keyring.edSk), pqSk: unb64(otherOrgRoot.keyring.mldsaSk) };
    const otherAdminSignKeys = { edSk: unb64(otherOrgAdmin.keyring.edSk), pqSk: unb64(otherOrgAdmin.keyring.mldsaSk) };

    dateSpy.mockReturnValue(nowMs);
    const rootCert = issueCert(
      { keys: rootSignKeys, issuerFpr: root.fpr },
      { org: "PigeonOrg", subject: root.fpr, subjectPq: root.pqAnchor, role: "root", days: 365 },
    );
    const adminCert = issueCert(
      { keys: rootSignKeys, issuerFpr: root.fpr },
      { org: "PigeonOrg", subject: admin.fpr, subjectPq: admin.pqAnchor, role: "admin", days: 180 },
    );
    const memberCert = issueCert(
      { keys: adminSignKeys, issuerFpr: admin.fpr },
      { org: "PigeonOrg", subject: member.fpr, subjectPq: member.pqAnchor, role: "member", days: 90 },
    );
    const otherOrgRootCert = issueCert(
      { keys: otherRootSignKeys, issuerFpr: otherOrgRoot.fpr },
      { org: "OtherOrg", subject: otherOrgRoot.fpr, subjectPq: otherOrgRoot.pqAnchor, role: "root", days: 365 },
    );
    const otherOrgAdminCert = issueCert(
      { keys: otherRootSignKeys, issuerFpr: otherOrgRoot.fpr },
      { org: "OtherOrg", subject: otherOrgAdmin.fpr, subjectPq: otherOrgAdmin.pqAnchor, role: "admin", days: 180 },
    );

    // Revocations
    dateSpy.mockReturnValue(nowMs + 1_000);
    const selfMember = issueRevocation(
      { keys: memberSignKeys, issuerFpr: member.fpr },
      { subject: member.fpr, reason: "self-compromised" },
    );
    dateSpy.mockReturnValue(nowMs + 1_100);
    const adminRevokesMember = issueRevocation(
      { keys: adminSignKeys, issuerFpr: admin.fpr },
      { subject: member.fpr, reason: "member-offboard" },
    );
    dateSpy.mockReturnValue(nowMs + 1_200);
    const rootRevokesAdmin = issueRevocation(
      { keys: rootSignKeys, issuerFpr: root.fpr },
      { subject: admin.fpr, reason: "admin-rotated-out" },
    );
    dateSpy.mockReturnValue(nowMs + 1_300);
    const memberRevokesAdmin = issueRevocation(
      { keys: memberSignKeys, issuerFpr: member.fpr },
      { subject: admin.fpr, reason: "unauthorized-subordinate" },
    );
    dateSpy.mockReturnValue(nowMs + 1_400);
    const otherOrgAdminRevokesMember = issueRevocation(
      { keys: otherAdminSignKeys, issuerFpr: otherOrgAdmin.fpr },
      { subject: member.fpr, reason: "unauthorized-cross-org" },
    );

    // Safety number
    const aPgp = " 1111 1111 AA BB ";
    const bPgp = "22222222ccdd";
    const expectedSn = await safetyNumberV2(
      { pgpFpr: aPgp, pqFpr: root.pqFpr },
      { pgpFpr: bPgp, pqFpr: admin.pqFpr },
    );

    // Keyring protection
    const passphrase = "Phase2#KeyringPass!2026";
    const iters = 12_000;
    const encrypted = await protectKeyringWebCrypto(member.keyring, passphrase, iters);
    const plaintext = await protectKeyringWebCrypto(member.keyring, "", iters);

    // Seals
    const singleTs = nowMs + 2_000;
    dateSpy.mockReturnValue(singleTs);
    const singleText = "Single recipient seal without context";
    const singleSeal = sealV2(
      singleText,
      { fpr: root.fpr, keyring: root.keyring },
      [{ fpr: admin.fpr, bundle: admin.bundle }],
    );

    const multiTs = nowMs + 3_000;
    dateSpy.mockReturnValue(multiTs);
    const multiText = "\uFEFF多收件人 + BOM + 上下文 😀";
    const multiSeal = sealV2(
      multiText,
      { fpr: root.fpr, keyring: root.keyring },
      [
        { fpr: admin.fpr, bundle: admin.bundle },
        { fpr: member.fpr, bundle: member.bundle },
      ],
      {
        bundle: root.bundle,
        ctx: {
          roomId: "room:phase2-interop",
          msgId: "MSGPHASE2",
          recipients: [member.fpr.toUpperCase(), admin.fpr.toUpperCase(), admin.fpr],
        },
      },
    );

    const retTs = nowMs + 4_000;
    const adminRot = rotateKeyring(admin.keyring, 14, nowMs + 3_500);
    const adminB2 = buildBundle({
      pgpPublic: admin.bundle.pgp,
      pgpFpr: admin.fpr,
      pgpSig: admin.bundle.pgpSig,
      keyring: adminRot,
      certs: [],
      revocations: [],
    });
    dateSpy.mockReturnValue(retTs);
    const retText = "sealed-before-rotation";
    const retSeal = sealV2(
      retText,
      { fpr: admin.fpr, keyring: adminRot },
      [{ fpr: member.fpr, bundle: member.bundle }],
      { bundle: adminB2 },
    );

    return {
      producer: "typescript",
      nowMs,
      canonicalJson: canonicalCases,
      identities: { root, admin, member, otherOrgRoot, otherOrgAdmin },
      extraFieldBundle: { raw: extraRaw, canonicalHash: extraHash },
      halfwayBundles,
      rotation: {
        beforeKeyring: member.keyring,
        afterKeyring,
        rotatedAtMs,
        graceDays,
        withinGraceMs: rotatedAtMs + 5_000,
        afterGraceMs: rotatedAtMs + graceDays * 86_400_000 + 1_000,
        afterBundle,
      },
      certs: { rootCert, adminCert, memberCert, otherOrgRootCert, otherOrgAdminCert },
      revocations: {
        selfMember,
        adminRevokesMember,
        rootRevokesAdmin,
        memberRevokesAdmin,
        otherOrgAdminRevokesMember,
      },
      safetyNumber: {
        aPgp,
        aPq: root.pqFpr,
        bPgp,
        bPq: admin.pqFpr,
        expected: expectedSn,
      },
      keyringProtection: { passphrase, iters, encrypted, plaintext },
      seals: {
        singleNoCtx: {
          seal: singleSeal,
          bytesB64: b64(sealToBytes(singleSeal)),
          plaintext: singleText,
          ts: singleTs,
        },
        multiWithCtxAndSb: {
          seal: multiSeal,
          bytesB64: b64(sealToBytes(multiSeal)),
          plaintext: multiText,
          ts: multiTs,
          roomId: "room:phase2-interop",
          msgId: "MSGPHASE2",
        },
        forRetiringKey: {
          seal: retSeal,
          bytesB64: b64(sealToBytes(retSeal)),
          plaintext: retText,
          ts: retTs,
        },
      },
    };
  } finally {
    dateSpy.mockRestore();
  }
}

async function verifyFixtureInTypeScript(fixture: Phase2Fixture): Promise<void> {
  // 1) canonicalJson
  for (const c of fixture.canonicalJson) {
    expect(canonicalJson(c.input), `canonicalJson ${c.name} (${fixture.producer})`).toBe(c.expected);
  }

  // 2) Identities & bundles
  const allIds = [
    fixture.identities.root,
    fixture.identities.admin,
    fixture.identities.member,
    fixture.identities.otherOrgRoot,
    fixture.identities.otherOrgAdmin,
  ];
  for (const id of allIds) {
    expect(() => validatePqKeyringStructure(id.keyring)).not.toThrow();
    expect(keyringIdentityAnchor(id.keyring)).toBe(id.pqAnchor);
    expect(pqIdentityAnchor(id.bundle)).toBe(id.pqAnchor);
    expect(keyringFingerprint(id.keyring)).toBe(id.pqFpr);
    expect(pqFingerprint(id.bundle)).toBe(id.pqFpr);
    expect(bundleCanonicalHash(id.bundle)).toBe(id.bundleCanonicalHash);
    expect(
      toHex(
        bundlePgpBindingPayload({
          v: id.bundle.v,
          pgpFpr: id.fpr,
          edPk: id.bundle.edPk,
          mldsaPk: id.bundle.mldsaPk,
          kemPk: id.bundle.kemPk,
          xPk: id.bundle.xPk,
          gen: id.bundle.gen ?? 1,
        }),
      ),
    ).toBe(id.pgpBindingPayloadHex);
    expect(verifyBundleSelfSig(id.bundle)).toBe(true);

    const bundleJson = JSON.stringify(id.bundle);
    expect(inspectKeyMaterial(bundleJson).kind).toBe("bundle-v2");
    expect(extractPgpPublicKey(bundleJson)).toBe(id.bundle.pgp);

    expect(verifyBundleSelfSig({ ...id.bundle, pqFpr: "0".repeat(64) })).toBe(false);
    expect(verifyBundleSelfSig({ ...id.bundle, pqAnchor: "f".repeat(64) })).toBe(false);
    expect(verifyBundleSelfSig({ ...id.bundle, sigs: { ...id.bundle.sigs, ed: b64(new Uint8Array(64)) } })).toBe(false);
  }

  // Extra fields preserved in bundle hash & self-sig
  expect(verifyBundleSelfSig(fixture.extraFieldBundle.raw as unknown as BundleV2)).toBe(true);
  expect(bundleCanonicalHash(fixture.extraFieldBundle.raw as unknown as BundleV2)).toBe(
    fixture.extraFieldBundle.canonicalHash,
  );
  expect(
    verifyBundleSelfSig({ ...fixture.extraFieldBundle.raw, xCustomTag: "mutated" } as unknown as BundleV2),
  ).toBe(false);

  // P1-02: Halfway binary64 signed bundles verify identically in TypeScript
  expect(fixture.halfwayBundles).toHaveLength(2);
  for (const hb of fixture.halfwayBundles) {
    expect(verifyBundleSelfSig(hb.raw as unknown as BundleV2)).toBe(true);
    expect(bundleCanonicalHash(hb.raw as unknown as BundleV2)).toBe(hb.canonicalHash);
  }

  // 3) Rotation & retiring epochs
  expect(() => validatePqKeyringStructure(fixture.rotation.afterKeyring)).not.toThrow();
  expect(keyringIdentityAnchor(fixture.rotation.afterKeyring)).toBe(
    keyringIdentityAnchor(fixture.rotation.beforeKeyring),
  );
  expect(keyringFingerprint(fixture.rotation.afterKeyring)).not.toBe(
    keyringFingerprint(fixture.rotation.beforeKeyring),
  );
  expect(activeRetiringEpochs(fixture.rotation.afterKeyring, fixture.rotation.withinGraceMs)).toHaveLength(1);
  expect(activeRetiringEpochs(fixture.rotation.afterKeyring, fixture.rotation.afterGraceMs)).toHaveLength(0);
  expect(verifyBundleSelfSig(fixture.rotation.afterBundle)).toBe(true);

  // 4) Cert chain
  const lookupMap = new Map<string, ChainLookupKey>();
  for (const id of allIds) {
    lookupMap.set(normalizeFpr(id.fpr), {
      edPk: unb64(id.bundle.edPk),
      pqPk: unb64(id.bundle.mldsaPk),
      pqAnchor: id.pqAnchor,
      pqFpr: id.pqFpr,
    });
  }
  const lookup = (fpr: string) => lookupMap.get(normalizeFpr(fpr)) ?? null;
  const validNow = fixture.nowMs + 10_000;
  const certs = [
    fixture.certs.rootCert,
    fixture.certs.adminCert,
    fixture.certs.memberCert,
    fixture.certs.otherOrgRootCert,
    fixture.certs.otherOrgAdminCert,
  ];
  const rootKey = lookup(fixture.identities.root.fpr)!;
  expect(verifyCert(fixture.certs.rootCert, rootKey.edPk, rootKey.pqPk, validNow)).toBe(true);

  const trustedRoots = new Set([fixture.identities.root.fpr]);
  const chainRes = verifyChain(certs, fixture.identities.member.fpr, lookup, validNow, { trustedRoots });
  expect(chainRes).toEqual({
    ok: true,
    role: "member",
    org: "PigeonOrg",
    rootFpr: fixture.identities.root.fpr,
  });
  expect(
    verifyChain(certs, fixture.identities.member.fpr, lookup, validNow, {
      trustedRoots: new Set([fixture.identities.otherOrgRoot.fpr]),
    }).ok,
  ).toBe(false);
  expect(verifyChain(certs, fixture.identities.member.fpr, lookup, fixture.certs.memberCert.notAfter + 1).ok).toBe(
    false,
  );

  // 5) Revocations
  expect(findActiveRevocation([fixture.revocations.selfMember], fixture.identities.member.fpr, lookup)).not.toBeNull();
  expect(
    findActiveRevocation([fixture.revocations.adminRevokesMember], fixture.identities.member.fpr, lookup),
  ).toBeNull();
  expect(
    findActiveRevocation([fixture.revocations.adminRevokesMember], fixture.identities.member.fpr, lookup, {
      certs,
      trustedRoots,
      now: validNow,
    }),
  ).not.toBeNull();
  expect(
    isAuthorizedRevoker(
      fixture.identities.root.fpr,
      fixture.identities.admin.fpr,
      certs,
      lookup,
      validNow,
      trustedRoots,
    ),
  ).toBe(true);
  expect(
    findActiveRevocation([fixture.revocations.rootRevokesAdmin], fixture.identities.admin.fpr, lookup, {
      certs,
      trustedRoots,
      now: validNow,
    }),
  ).not.toBeNull();
  expect(
    findActiveRevocation([fixture.revocations.memberRevokesAdmin], fixture.identities.admin.fpr, lookup, {
      certs,
      trustedRoots,
      now: validNow,
    }),
  ).toBeNull();
  expect(
    findActiveRevocation([fixture.revocations.otherOrgAdminRevokesMember], fixture.identities.member.fpr, lookup, {
      certs,
      trustedRoots,
      now: validNow,
    }),
  ).toBeNull();

  // 6) Safety number v2
  const sn1 = await safetyNumberV2(
    { pgpFpr: fixture.safetyNumber.aPgp, pqFpr: fixture.safetyNumber.aPq },
    { pgpFpr: fixture.safetyNumber.bPgp, pqFpr: fixture.safetyNumber.bPq },
  );
  const sn2 = await safetyNumberV2(
    { pgpFpr: fixture.safetyNumber.bPgp, pqFpr: fixture.safetyNumber.bPq },
    { pgpFpr: fixture.safetyNumber.aPgp, pqFpr: fixture.safetyNumber.aPq },
  );
  expect(sn1).toBe(fixture.safetyNumber.expected);
  expect(sn2).toBe(fixture.safetyNumber.expected);

  // 7) Keyring protection
  const decEnc = await unprotectKeyringWebCrypto(
    fixture.keyringProtection.encrypted,
    fixture.keyringProtection.passphrase,
  );
  expect(decEnc.edPk).toBe(fixture.identities.member.keyring.edPk);
  expect(decEnc.mldsaPk).toBe(fixture.identities.member.keyring.mldsaPk);
  const decPlain = await unprotectKeyringWebCrypto(fixture.keyringProtection.plaintext, "");
  expect(decPlain.edPk).toBe(fixture.identities.member.keyring.edPk);
  await expect(unprotectKeyringWebCrypto(fixture.keyringProtection.encrypted, "WrongPass")).rejects.toBeInstanceOf(
    KeyringPassphraseError,
  );
  await expect(unprotectKeyringWebCrypto(fixture.keyringProtection.encrypted, "")).rejects.toBeInstanceOf(
    KeyringPassphraseError,
  );

  // 8) Seals (P2-03: assert exact byte-for-byte wire round-trip on all 3 seals + top-level extension preservation)
  const s1Bytes = unb64(fixture.seals.singleNoCtx.bytesB64);
  expect(isSealV2(s1Bytes)).toBe(true);
  const s1Parsed = parseSeal(s1Bytes);
  expect(b64(sealToBytes(s1Parsed))).toBe(fixture.seals.singleNoCtx.bytesB64);
  const o1 = openSealV2(
    s1Parsed,
    { fpr: fixture.identities.admin.fpr, keyring: fixture.identities.admin.keyring },
    { edPk: fixture.identities.root.bundle.edPk, mldsaPk: fixture.identities.root.bundle.mldsaPk },
    { now: validNow, expectedFrom: fixture.identities.root.fpr, currentSenderBundleGen: 1 },
  );
  expect(o1.text).toBe(fixture.seals.singleNoCtx.plaintext);
  expect(o1.ts).toBe(fixture.seals.singleNoCtx.ts);
  expect(o1.sigOk).toBe(true);
  expect(o1.viaRetiringKey).toBe(false);
  expect(o1.sbAuthentic).toBe(false);
  expect(o1.bundleUpdated).toBe(false);
  expect(o1.contextOk).toBe(true);

  // Multi-recipient with ctx, sb, and leading BOM
  const s2Bytes = unb64(fixture.seals.multiWithCtxAndSb.bytesB64);
  expect(isSealV2(s2Bytes)).toBe(true);
  const s2Parsed = parseSeal(s2Bytes);
  expect(b64(sealToBytes(s2Parsed))).toBe(fixture.seals.multiWithCtxAndSb.bytesB64);
  expect(extractSenderBundle(s2Parsed)).not.toBeNull();

  // P2-03: unknown top-level transport field survives parse/serialize and opens with valid sig + context
  const s2Ext = { ...s2Parsed, displayName: "Alice 🕊️" } as SealV2 & { displayName: string };
  const s2ExtRt = parseSeal(sealToBytes(s2Ext)) as SealV2 & { displayName?: string };
  expect(s2ExtRt.displayName).toBe("Alice 🕊️");
  const o2Ext = openSealV2(
    s2ExtRt,
    { fpr: fixture.identities.admin.fpr, keyring: fixture.identities.admin.keyring },
    { edPk: fixture.identities.root.bundle.edPk, mldsaPk: fixture.identities.root.bundle.mldsaPk },
    {
      now: validNow,
      expectedFrom: fixture.identities.root.fpr,
      expectedRoomId: fixture.seals.multiWithCtxAndSb.roomId,
      expectedMsgId: fixture.seals.multiWithCtxAndSb.msgId,
      currentSenderBundleGen: 1,
      requireRecipients: true,
    },
  );
  expect(o2Ext.sigOk).toBe(true);
  expect(o2Ext.contextOk).toBe(true);
  expect(o2Ext.sbAuthentic).toBe(true);
  for (const recId of [fixture.identities.admin, fixture.identities.member]) {
    const o2 = openSealV2(
      s2Parsed,
      { fpr: recId.fpr, keyring: recId.keyring },
      { edPk: fixture.identities.root.bundle.edPk, mldsaPk: fixture.identities.root.bundle.mldsaPk },
      {
        now: validNow,
        expectedFrom: fixture.identities.root.fpr,
        expectedRoomId: fixture.seals.multiWithCtxAndSb.roomId,
        expectedMsgId: fixture.seals.multiWithCtxAndSb.msgId,
        currentSenderBundleGen: 1,
        requireRecipients: true,
      },
    );
    expect(o2.text).toBe(fixture.seals.multiWithCtxAndSb.plaintext);
    expect(o2.text.startsWith("\uFEFF")).toBe(true);
    expect(o2.sigOk).toBe(true);
    expect(o2.sbAuthentic).toBe(true);
    expect(o2.bundleUpdated).toBe(true);
    expect(o2.contextOk).toBe(true);
  }

  // Tamper / context failure checks
  expect(
    openSealV2(
      s2Parsed,
      { fpr: fixture.identities.admin.fpr, keyring: fixture.identities.admin.keyring },
      { edPk: fixture.identities.root.bundle.edPk, mldsaPk: fixture.identities.root.bundle.mldsaPk },
      { now: validNow, expectedRoomId: "room:wrong", requireRecipients: true },
    ).contextOk,
  ).toBe(false);
  expect(
    openSealV2(
      s1Parsed,
      { fpr: fixture.identities.admin.fpr, keyring: fixture.identities.admin.keyring },
      { edPk: fixture.identities.root.bundle.edPk, mldsaPk: fixture.identities.root.bundle.mldsaPk },
      { now: validNow, requireRecipients: true },
    ).contextOk,
  ).toBe(false);
  expect(
    openSealV2(
      { ...s2Parsed, sigs: { ...s2Parsed.sigs, ed: b64(new Uint8Array(64)) } },
      { fpr: fixture.identities.admin.fpr, keyring: fixture.identities.admin.keyring },
      { edPk: fixture.identities.root.bundle.edPk, mldsaPk: fixture.identities.root.bundle.mldsaPk },
      { now: validNow },
    ).sigOk,
  ).toBe(false);
  expect(extractSenderBundle({ ...s2Parsed, sb: fixture.identities.admin.bundle })).toBeNull();
  const badWrap: SealV2 = {
    ...s2Parsed,
    rec: s2Parsed.rec.map((r, i) => (i === 0 ? { ...r, wk: b64(new Uint8Array(48)) } : r)),
  };
  expect(() =>
    openSealV2(
      badWrap,
      { fpr: fixture.identities.admin.fpr, keyring: fixture.identities.admin.keyring },
      { edPk: fixture.identities.root.bundle.edPk, mldsaPk: fixture.identities.root.bundle.mldsaPk },
      { now: validNow },
    ),
  ).toThrow();

  // Retiring key + rotation propagation & rollback guard
  const s3Bytes = unb64(fixture.seals.forRetiringKey.bytesB64);
  const s3Parsed = parseSeal(s3Bytes);
  expect(b64(sealToBytes(s3Parsed))).toBe(fixture.seals.forRetiringKey.bytesB64);
  const o3 = openSealV2(
    s3Parsed,
    { fpr: fixture.identities.member.fpr, keyring: fixture.rotation.afterKeyring },
    { edPk: fixture.identities.admin.bundle.edPk, mldsaPk: fixture.identities.admin.bundle.mldsaPk },
    { now: fixture.rotation.withinGraceMs, expectedFrom: fixture.identities.admin.fpr, currentSenderBundleGen: 1 },
  );
  expect(o3.text).toBe(fixture.seals.forRetiringKey.plaintext);
  expect(o3.viaRetiringKey).toBe(true);
  expect(o3.sigOk).toBe(true);
  expect(o3.sbAuthentic).toBe(true);
  expect(o3.bundleUpdated).toBe(true);

  const o3Rollback = openSealV2(
    s3Parsed,
    { fpr: fixture.identities.member.fpr, keyring: fixture.rotation.afterKeyring },
    { edPk: fixture.identities.admin.bundle.edPk, mldsaPk: fixture.identities.admin.bundle.mldsaPk },
    { now: fixture.rotation.withinGraceMs, expectedFrom: fixture.identities.admin.fpr, currentSenderBundleGen: 3 },
  );
  expect(o3Rollback.bundleUpdated).toBe(false);

  expect(() =>
    openSealV2(
      s3Parsed,
      { fpr: fixture.identities.member.fpr, keyring: fixture.rotation.afterKeyring },
      { edPk: fixture.identities.admin.bundle.edPk, mldsaPk: fixture.identities.admin.bundle.mldsaPk },
      { now: fixture.rotation.afterGraceMs },
    ),
  ).toThrow();
}

describe("pigeon-core Phase 2 bidirectional TS <-> Rust interop & Tauri IPC", () => {
  const g = globalThis as unknown as { window?: { __TAURI_INTERNALS__?: unknown } };
  const hadWindow = Object.prototype.hasOwnProperty.call(g, "window");
  const originalWindow = g.window;

  afterEach(() => {
    if (!hadWindow) {
      delete g.window;
    } else {
      g.window = originalWindow;
    }
  });

  it("verifies (and optionally regenerates) TypeScript Phase 2 golden vectors", async () => {
    if (getNodeEnv("REGENERATE_TS_PHASE2_VECTORS") === "1") {
      const fixture = await generateTsPhase2Fixture();
      await verifyFixtureInTypeScript(fixture);
      await writeFixtureFile("pigeon-core/fixtures/ts_phase2_vectors.json", JSON.stringify(fixture, null, 2));
      return;
    }
    const fixture = tsPhase2VectorsJson as unknown as Phase2Fixture;
    expect(fixture.producer).toBe("typescript");
    await verifyFixtureInTypeScript(fixture);
  });

  it("verifies Rust-generated Phase 2 golden vectors in TypeScript", async () => {
    const fixture = rustPhase2VectorsJson as unknown as Phase2Fixture;
    expect(fixture.producer).toBe("rust");
    await verifyFixtureInTypeScript(fixture);
  });

  it("matches Rust boundary conformance on keyring protection, strict Base64, binary64 fractions, and keypair self-tests", async () => {
    const kr = createKeyring();
    const krOther = createKeyring();
    const enc = await protectKeyringWebCrypto(kr, "BoundPass#1", 12_000);

    // Corrupted inputs must throw KeyringCorruptedError (never KeyringPassphraseError)
    const corruptPayloads: Array<[string, string]> = [
      ["malformed_json", "{not-json"],
      ["array_json", "[]"],
      ["enc_null", enc.replace('"PBKDF2-SHA256/XChaCha20-Poly1305"', "null")],
      ["enc_empty", enc.replace('"PBKDF2-SHA256/XChaCha20-Poly1305"', '""')],
      ["enc_wrong", enc.replace("PBKDF2-SHA256/XChaCha20-Poly1305", "AES-GCM")],
      ["iters_null", enc.replace("12000", "null")],
      ["iters_low", enc.replace("12000", "9999")],
      ["iters_high", enc.replace("12000", "1000001")],
      ["iters_adj_below_min", enc.replace("12000", "9999.999999999999")],
      ["iters_adj_above", enc.replace("12000", "12000.000000000002")],
      ["iters_half", enc.replace("12000", "12000.5")],
    ];
    for (const [label, payload] of corruptPayloads) {
      await expect(unprotectKeyringWebCrypto(payload, "BoundPass#1"), label).rejects.toBeInstanceOf(
        KeyringCorruptedError,
      );
    }

    // Integral float 12000.0 accepted identically to Rust
    const floatInt = enc.replace("12000", "12000.0");
    expect((await unprotectKeyringWebCrypto(floatInt, "BoundPass#1")).edPk).toBe(kr.edPk);

    // Non-canonical Base64 (unpadded, whitespace, non-zero trailing pad bits) rejected
    const parsedEnv = JSON.parse(enc) as Record<string, unknown>;
    const origSalt = String(parsedEnv.salt);
    await expect(
      unprotectKeyringWebCrypto(JSON.stringify({ ...parsedEnv, salt: origSalt.replace(/=+$/, "") }), "BoundPass#1"),
    ).rejects.toBeInstanceOf(KeyringCorruptedError);
    await expect(
      unprotectKeyringWebCrypto(JSON.stringify({ ...parsedEnv, salt: `${origSalt}\n` }), "BoundPass#1"),
    ).rejects.toBeInstanceOf(KeyringCorruptedError);
    const badPadSalt = `${origSalt.slice(0, 21)}${origSalt[21] === "B" ? "C" : "B"}==`;
    await expect(
      unprotectKeyringWebCrypto(JSON.stringify({ ...parsedEnv, salt: badPadSalt }), "BoundPass#1"),
    ).rejects.toBeInstanceOf(KeyringCorruptedError);

    // All 4 mathematical keypair self-tests reject mismatches
    expect(() => validatePqKeyringStructure({ ...kr, edPk: krOther.edPk })).toThrow(KeyringCorruptedError);
    expect(() => validatePqKeyringStructure({ ...kr, mldsaPk: krOther.mldsaPk })).toThrow(KeyringCorruptedError);
    expect(() => validatePqKeyringStructure({ ...kr, kem: { ...kr.kem, xPk: krOther.kem.xPk } })).toThrow(
      KeyringCorruptedError,
    );
    expect(() => validatePqKeyringStructure({ ...kr, kem: { ...kr.kem, pk: krOther.kem.pk } })).toThrow(
      KeyringCorruptedError,
    );

    // Plaintext keyring with injected "enc" property or unsafe integer createdAt (2^53) rejected
    await expect(unprotectKeyringWebCrypto(JSON.stringify({ ...kr, enc: null }), "")).rejects.toBeInstanceOf(
      KeyringCorruptedError,
    );
    await expect(
      unprotectKeyringWebCrypto(JSON.stringify({ ...kr, createdAt: 9_007_199_254_740_992 }), ""),
    ).rejects.toBeInstanceOf(KeyringCorruptedError);

    // Invalid UTF-8 SealV2 bytes & invalid bundle gen rejected identically to Rust
    const invalidUtf8 = new Uint8Array([0xff, 0xfe, 0x7b, 0x7d]);
    expect(isSealV2(invalidUtf8)).toBe(false);
    expect(() => parseSeal(invalidUtf8)).toThrow();
    const validBundle = buildBundle({
      pgpPublic: "-----BEGIN PGP PUBLIC KEY BLOCK-----\nX\n-----END PGP PUBLIC KEY BLOCK-----",
      pgpFpr: "a".repeat(40),
      keyring: kr,
    });
    for (const badGen of [0, 1.5, 0.9999999999999999]) {
      expect(verifyBundleSelfSig({ ...validBundle, gen: badGen })).toBe(false);
    }
    expect(inspectKeyMaterial("-----begin pgp private key block-----\nabc").kind).toBe("invalid");

    // P1-01: Exact 2,097,152-byte multibyte UTF-8 keyring round-trips clear & encrypted in WebCrypto;
    // 2,097,153-byte plaintext rejected on protect & clear read; >3 MiB stored rejected.
    const utf8Len = (s: string) => new TextEncoder().encode(s).byteLength;
    const makePaddedKeyring = (targetUtf8Bytes: number): PqKeyring & { pad: string } => {
      const base = { ...kr, pad: "" };
      const needed = targetUtf8Bytes - utf8Len(JSON.stringify(base));
      const cjkCount = Math.floor(needed / 3);
      const rem = needed % 3;
      const out = { ...kr, pad: `${"密".repeat(cjkCount)}${"a".repeat(rem)}` };
      expect(utf8Len(JSON.stringify(out))).toBe(targetUtf8Bytes);
      return out;
    };
    const exact2mKr = makePaddedKeyring(MAX_KEYRING_PLAINTEXT_BYTES);
    const clear2m = await protectKeyringWebCrypto(exact2mKr, "", 12_000);
    expect(utf8Len(clear2m)).toBe(MAX_KEYRING_PLAINTEXT_BYTES);
    const clear2mOut = (await unprotectKeyringWebCrypto(clear2m, "")) as PqKeyring & { pad?: string };
    expect(clear2mOut.edPk).toBe(kr.edPk);
    expect(clear2mOut.pad).toBe(exact2mKr.pad);

    const enc2m = await protectKeyringWebCrypto(exact2mKr, "CapPass#2026", 12_000);
    expect(utf8Len(enc2m)).toBeGreaterThan(MAX_KEYRING_PLAINTEXT_BYTES);
    expect(utf8Len(enc2m)).toBeLessThanOrEqual(MAX_KEYRING_STORED_BYTES);
    const enc2mOut = (await unprotectKeyringWebCrypto(enc2m, "CapPass#2026")) as PqKeyring & { pad?: string };
    expect(enc2mOut.edPk).toBe(kr.edPk);
    expect(enc2mOut.pad).toBe(exact2mKr.pad);

    const over2mKr = makePaddedKeyring(MAX_KEYRING_PLAINTEXT_BYTES + 1);
    await expect(protectKeyringWebCrypto(over2mKr, "", 12_000)).rejects.toBeInstanceOf(KeyringCorruptedError);
    await expect(protectKeyringWebCrypto(over2mKr, "CapPass#2026", 12_000)).rejects.toBeInstanceOf(
      KeyringCorruptedError,
    );
    await expect(unprotectKeyringWebCrypto(JSON.stringify(over2mKr), "")).rejects.toBeInstanceOf(
      KeyringCorruptedError,
    );
    const over3mStored = `{"enc":"PBKDF2-SHA256/XChaCha20-Poly1305","pad":"${"x".repeat(MAX_KEYRING_STORED_BYTES)}"}`;
    await expect(unprotectKeyringWebCrypto(over3mStored, "CapPass#2026")).rejects.toBeInstanceOf(
      KeyringCorruptedError,
    );

    // P1-02: Raw JSON JCS finite number formatting parity with Rust
    const jcsCases: Array<[string, string]> = [
      ["-0.0", "0"],
      ["1e-6", "0.000001"],
      ["1e-7", "1e-7"],
      ["1e16", "10000000000000000"],
      ["1e17", "100000000000000000"],
      ["1e20", "100000000000000000000"],
      ["1e21", "1e+21"],
      ["9007199254740993", "9007199254740992"],
      ["1424953923781206.25", "1424953923781206.2"],
      ["1000000000000000.25", "1000000000000000.2"],
      ["-1424953923781206.25", "-1424953923781206.2"],
    ];
    for (const [raw, expected] of jcsCases) {
      expect(canonicalJson(JSON.parse(raw)), raw).toBe(expected);
    }

    // P2-01: Contact import BOM & tab/CRLF whitespace parity
    const armor = "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nARMOR-P2-01\n-----END PGP PUBLIC KEY BLOCK-----";
    const bP201 = buildBundle({
      pgpPublic: armor,
      pgpFpr: "a".repeat(40),
      gen: 1,
      keyring: kr,
    });
    const bP201Json = JSON.stringify(bP201);
    expect(inspectKeyMaterial(`\uFEFF${bP201Json}`).kind).toBe("bundle-v2");
    expect(extractPgpPublicKey(`\uFEFF${bP201Json}`)).toBe(armor);
    expect(inspectKeyMaterial(`\uFEFF${armor}`)).toEqual({ kind: "pgp-v1", pgpArmor: armor });
    expect(extractPgpPublicKey(`\uFEFF${armor}`)).toBe(armor);
    expect(inspectKeyMaterial(`\t\r\n  ${bP201Json}\r\n\t `).kind).toBe("bundle-v2");
    expect(extractPgpPublicKey(`\t\r\n  ${bP201Json}\r\n\t `)).toBe(armor);

    // P2-02: ECMAScript whitespace (\uFEFF stripped, \u0085 preserved) in normalizeFpr & safetyNumberV2
    expect(normalizeFpr("\uFEFF AA\tBB\u0085CC ")).toBe("aabb\u0085cc");
    const snWsA = await safetyNumberV2(
      { pgpFpr: "\uFEFFAA BB\u0085CC", pqFpr: "deadbeef" },
      { pgpFpr: "\tDD EE\u{1F600}", pqFpr: "cafe" },
    );
    const snWsB = await safetyNumberV2(
      { pgpFpr: "dd ee\u{1F600}", pqFpr: "CAFE" },
      { pgpFpr: "aabb\u0085cc", pqFpr: "DEADBEEF" },
    );
    expect(snWsA).toBe(snWsB);
    expect(snWsA).toBe("69455 17125 15732 43802 92443 13672 08962 69898 89951 17167 53614 83434");
    // R2-01: Whole-string Unicode lowercasing (Greek final sigma) before whitespace stripping
    expect(normalizeFpr("aΣ")).toBe("aς");
    expect(normalizeFpr("aΣ b")).toBe("aςb");
    expect(await safetyNumberV2({ pgpFpr: "aΣ b", pqFpr: "aΣ" }, { pgpFpr: "cΣ", pqFpr: "dΣ" })).toBe(
      "05379 03845 93009 49926 18758 14542 02318 44999 92958 31133 55224 17008",
    );

    // P2-04: Terminal generation u32::MAX accepted by validator, rejected on next rotation
    const maxGenKr: PqKeyring = { ...kr, gen: 0xffff_ffff };
    expect(() => validatePqKeyringStructure(maxGenKr)).not.toThrow();
    expect(() => rotateKeyring(maxGenKr, 14, 1_734_400_000_100)).toThrow(/overflow/);
  });

  it("enforces fail-closed native Tauri IPC outcomes for core_protect_keyring and core_unprotect_keyring", async () => {
    const kr = createKeyring();
    const krOther = createKeyring();
    const validProtected = await protectKeyringWebCrypto(kr, "NativePass#2026", 310_000);
    const calls: Array<{ cmd: string; args: unknown }> = [];

    let handler: (cmd: string, args: unknown) => Promise<unknown> = async () => {
      throw new Error("unconfigured");
    };
    g.window = {
      __TAURI_INTERNALS__: {
        invoke: async (cmd: string, args?: unknown) => {
          calls.push({ cmd, args });
          return handler(cmd, args);
        },
      },
    };

    // 1) core_protect_keyring happy path + fail-closed checks
    handler = async (cmd) => {
      expect(cmd).toBe("core_protect_keyring");
      return validProtected;
    };
    expect(await protectKeyring(kr, "NativePass#2026")).toBe(validProtected);
    expect(calls[calls.length - 1]?.cmd).toBe("core_protect_keyring");

    // Empty passphrase skips IPC and returns plaintext JSON
    const prevCount = calls.length;
    const plain = await protectKeyring(kr, "");
    expect(calls.length).toBe(prevCount);
    expect(JSON.parse(plain).edPk).toBe(kr.edPk);

    // Wrong iters / bad shape / IPC rejection fail closed (never silently fallback to WebCrypto)
    handler = async () => validProtected.replace("310000", "12000");
    await expect(protectKeyring(kr, "NativePass#2026")).rejects.toThrow(/参数不匹配/);

    handler = async () => ({ notAString: true });
    await expect(protectKeyring(kr, "NativePass#2026")).rejects.toThrow(/无效/);

    handler = async () => {
      throw new Error("IPC_TRANSPORT_DOWN");
    };
    await expect(protectKeyring(kr, "NativePass#2026")).rejects.toThrow("IPC_TRANSPORT_DOWN");

    // 2) core_unprotect_keyring structured outcomes & fail-closed guarantees
    handler = async (cmd) => {
      expect(cmd).toBe("core_unprotect_keyring");
      return { status: "ok", keyring: kr };
    };
    expect((await unprotectKeyring(validProtected, "NativePass#2026")).edPk).toBe(kr.edPk);

    handler = async () => ({ status: "passphrase_mismatch", reason: "口令错误，无法解锁 PQ 私钥" });
    await expect(unprotectKeyring(validProtected, "Wrong")).rejects.toBeInstanceOf(KeyringPassphraseError);

    handler = async () => ({ status: "corrupted", reason: "PQ 密钥数据损坏" });
    await expect(unprotectKeyring("{bad", "Any")).rejects.toBeInstanceOf(KeyringCorruptedError);

    // Tampered keyring returned in "ok" must fail-closed with generic Error (NOT KeyringPassphraseError)
    handler = async () => ({ status: "ok", keyring: { ...kr, edPk: krOther.edPk } });
    const badOkErr = await unprotectKeyring(validProtected, "NativePass#2026").catch((e: unknown) => e);
    expect(badOkErr).toBeInstanceOf(Error);
    expect(badOkErr).not.toBeInstanceOf(KeyringPassphraseError);

    // Unexpected IPC shapes fail-closed and NEVER map to KeyringPassphraseError
    for (const badShape of [null, true, "ok", [], {}, { status: "unknown" }, { status: "corrupted", reason: "" }]) {
      handler = async () => badShape;
      const err = await unprotectKeyring(validProtected, "NativePass#2026").catch((e: unknown) => e);
      expect(err).toBeInstanceOf(Error);
      expect(err).not.toBeInstanceOf(KeyringPassphraseError);
    }

    // IPC transport error propagates directly (no silent WebCrypto fallback, never KeyringPassphraseError)
    handler = async () => {
      throw new Error("NATIVE_POOL_CRASHED");
    };
    const ipcErr = await unprotectKeyring(validProtected, "NativePass#2026").catch((e: unknown) => e);
    expect(ipcErr).toBeInstanceOf(Error);
    expect((ipcErr as Error).message).toBe("NATIVE_POOL_CRASHED");
    expect(ipcErr).not.toBeInstanceOf(KeyringPassphraseError);

    // 3) P1-01: Native-mode DB mock round-trips an exact 2,097,152-byte multibyte UTF-8 keyring
    //    both clear and encrypted (envelope ~2.80 MiB <= 3 MiB), and rejects 2,097,153-byte plaintext.
    const mockDb = createMockTauriDb();
    handler = async (cmd, args) => mockDb.invoke(cmd, (args ?? {}) as Record<string, unknown>);
    const utf8Len = (s: string) => new TextEncoder().encode(s).byteLength;
    const makePadded = (target: number): PqKeyring & { pad: string } => {
      const needed = target - utf8Len(JSON.stringify({ ...kr, pad: "" }));
      const out = { ...kr, pad: `${"密".repeat(Math.floor(needed / 3))}${"a".repeat(needed % 3)}` };
      expect(utf8Len(JSON.stringify(out))).toBe(target);
      return out;
    };
    const exact2m = makePadded(MAX_KEYRING_PLAINTEXT_BYTES);
    const nativeClear = await protectKeyring(exact2m, "");
    expect(((await unprotectKeyring(nativeClear, "")) as PqKeyring & { pad?: string }).pad).toBe(exact2m.pad);
    const nativeEnc = await protectKeyring(exact2m, "NativeCap#2026");
    expect(utf8Len(nativeEnc)).toBeGreaterThan(MAX_KEYRING_PLAINTEXT_BYTES);
    expect(utf8Len(nativeEnc)).toBeLessThanOrEqual(MAX_KEYRING_STORED_BYTES);
    expect(((await unprotectKeyring(nativeEnc, "NativeCap#2026")) as PqKeyring & { pad?: string }).pad).toBe(
      exact2m.pad,
    );
    await expect(protectKeyring(makePadded(MAX_KEYRING_PLAINTEXT_BYTES + 1), "NativeCap#2026")).rejects.toBeInstanceOf(
      KeyringCorruptedError,
    );
  });
});
