import * as openpgp from "openpgp";
import { afterEach, describe, expect, it, vi } from "vitest";
import tsPhase3VectorsJson from "../../pigeon-core/fixtures/ts_phase3_vectors.json";
import rustPhase3VectorsJson from "../../pigeon-core/fixtures/rust_phase3_vectors.json";
import { bundlePgpBindingPayload } from "../lib/bundle";
import * as pgp from "../lib/pgp";
import { createMockTauriDb } from "./mockTauriDb";

let activeNativeInvoke: ((cmd: string, args?: Record<string, unknown>) => Promise<unknown>) | null = null;

vi.mock("@tauri-apps/api/core", () => ({
  invoke: (cmd: string, args?: Record<string, unknown>) => {
    if (!activeNativeInvoke) {
      return Promise.reject(new Error(`No active native invoke handler for ${cmd}`));
    }
    return activeNativeInvoke(cmd, args);
  },
}));

interface Phase3KeyFixture {
  label: string;
  curve: pgp.CurveId;
  passphrase: string;
  hasPassphrase: boolean;
  publicKey: string;
  privateKey: string;
  binaryPublicKeyB64: string;
  binaryPrivateKeyB64: string;
  fingerprint: string;
  keyId: string;
  name: string;
  email: string;
}

interface Phase3UidCase {
  label: string;
  publicKey: string;
  fingerprint: string;
  keyId: string;
  expectedName: string;
  expectedEmail: string;
}

interface Phase3PassphraseChanges {
  fingerprint: string;
  protectedFromPlain: string;
  protectedFromPlainPass: string;
  changedPassKey: string;
  changedPassNew: string;
  changedPassOld: string;
  strippedToPlain: string;
}

interface Phase3MessageFixture {
  label: string;
  senderLabel: string;
  recipientLabels: string[];
  plaintextInput: string;
  expectedDecryptedText: string;
  binaryB64: string;
  expectedSignerKeyId: string;
  isContextPayload: boolean;
}

interface Phase3DetachedSigFixture {
  label: string;
  signerLabel: string;
  dataB64: string;
  sigB64: string;
}

interface Phase3UnencryptedSigned {
  signerLabel: string;
  expectedSignerKeyId: string;
  binaryB64: string;
}

interface Phase3ContextCase {
  label: string;
  encoded: string;
  expectedText: string;
  expectedCtx: pgp.PgpMessageContext | null;
}

interface Phase3SafetyNumberCase {
  fprA: string;
  fprB: string;
  expected: string;
}

interface Phase3KeySet {
  aliceCurve25519Protected: Phase3KeyFixture;
  bobCurve25519Plain: Phase3KeyFixture;
  carolP256Protected: Phase3KeyFixture;
  daveP256Plain: Phase3KeyFixture;
}

interface Phase3Fixture {
  producer: string;
  openpgpVersion?: string;
  keys: Phase3KeySet;
  uidCases: Phase3UidCase[];
  passphraseChanges: Phase3PassphraseChanges;
  messages: Phase3MessageFixture[];
  detachedSigs: Phase3DetachedSigFixture[];
  unencryptedSigned: Phase3UnencryptedSigned;
  contextCases: Phase3ContextCase[];
  safetyNumbers: Phase3SafetyNumberCase[];
}

function getEnv(name: string): string | undefined {
  const proc = (globalThis as unknown as { process?: { env?: Record<string, string | undefined> } }).process;
  return proc?.env?.[name];
}

async function writeTsPhase3FixtureFile(fix: Phase3Fixture): Promise<void> {
  const proc = (globalThis as unknown as { process?: { cwd?: () => string } }).process;
  const fsSpec = "node:fs";
  const pathSpec = "node:path";
  const fsMod = (await import(/* @vite-ignore */ fsSpec)) as {
    writeFileSync: (p: string, data: string, enc: string) => void;
  };
  const pathMod = (await import(/* @vite-ignore */ pathSpec)) as {
    resolve: (...parts: string[]) => string;
  };
  const outPath = pathMod.resolve(proc?.cwd?.() ?? ".", "pigeon-core/fixtures/ts_phase3_vectors.json");
  fsMod.writeFileSync(outPath, `${JSON.stringify(fix, null, 2)}\n`, "utf8");
}

function u8ToB64(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i += 0x8000) {
    bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return btoa(bin);
}

function b64ToU8(raw: string): Uint8Array {
  const bin = atob(raw);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function garbleArmorBody(armored: string): string {
  const lines = armored.split(/\r?\n/);
  const bodyIdx = lines.findIndex((l, i) => i > 1 && l.length >= 20 && !l.startsWith("-----") && !l.startsWith("="));
  if (bodyIdx < 0) throw new Error("missing armor body line");
  lines[bodyIdx] = "!!!!GARBLED-ARMOR-BODY!!!!";
  return lines.join("\n");
}

function keyByLabel(keys: Phase3KeySet, label: string): Phase3KeyFixture {
  switch (label) {
    case "aliceCurve25519Protected":
      return keys.aliceCurve25519Protected;
    case "bobCurve25519Plain":
      return keys.bobCurve25519Plain;
    case "carolP256Protected":
      return keys.carolP256Protected;
    case "daveP256Plain":
      return keys.daveP256Plain;
    default:
      throw new Error(`unknown key label: ${label}`);
  }
}

function setNativeBridge(handler: ((cmd: string, args?: Record<string, unknown>) => Promise<unknown>) | null): void {
  const g = globalThis as unknown as { window?: Record<string, unknown> };
  if (!g.window) g.window = {};
  if (handler) {
    activeNativeInvoke = handler;
    g.window.__TAURI_INTERNALS__ = { invoke: handler };
  } else {
    activeNativeInvoke = null;
    delete g.window.__TAURI_INTERNALS__;
  }
}

async function makeTsKeyFixture(
  label: string,
  name: string,
  email: string,
  passphrase: string,
  curve: pgp.CurveId,
): Promise<Phase3KeyFixture> {
  const gen = await pgp.generateIdentity({ name, email, passphrase, curve });
  const info = await pgp.inspectPublicKey(gen.publicKey);
  const pubKeyObj = await openpgp.readKey({ armoredKey: gen.publicKey });
  const privKeyObj = await openpgp.readPrivateKey({ armoredKey: gen.privateKey });
  return {
    label,
    curve,
    passphrase,
    hasPassphrase: passphrase.length > 0,
    publicKey: gen.publicKey,
    privateKey: gen.privateKey,
    binaryPublicKeyB64: u8ToB64(pubKeyObj.write()),
    binaryPrivateKeyB64: u8ToB64(privKeyObj.write()),
    fingerprint: gen.fingerprint,
    keyId: info.keyId,
    name: info.name,
    email: info.email,
  };
}

async function generateTsPhase3Fixture(): Promise<Phase3Fixture> {
  setNativeBridge(null);
  pgp.lockIdentity();

  const alice = await makeTsKeyFixture("aliceCurve25519Protected", "Alice", "alice@example.com", "AlicePass#2026", "curve25519");
  const bob = await makeTsKeyFixture("bobCurve25519Plain", "Bob", "bob@example.com", "", "curve25519");
  const carol = await makeTsKeyFixture("carolP256Protected", "Carol", "carol@example.com", "CarolP256#2026", "p256");
  const dave = await makeTsKeyFixture("daveP256Plain", "Dave", "dave@example.com", "", "p256");

  const uidSpecs: Array<{
    label: string;
    uid: openpgp.UserID;
    expectedName: string;
    expectedEmail: string;
  }> = [
    { label: "name_and_email", uid: { name: "Alice", email: "alice@example.com" }, expectedName: "Alice", expectedEmail: "alice@example.com" },
    { label: "name_only", uid: { name: "Carol", email: "" }, expectedName: "Carol", expectedEmail: "" },
    { label: "email_only", uid: { name: "", email: "only@example.com" }, expectedName: "", expectedEmail: "only@example.com" },
    { label: "cjk_with_comment", uid: { name: "张三", comment: "Dev", email: "zs@example.com" }, expectedName: "张三", expectedEmail: "zs@example.com" },
    { label: "empty_uid", uid: { name: "", email: "" }, expectedName: "", expectedEmail: "" },
  ];
  const uidCases: Phase3UidCase[] = [];
  for (const s of uidSpecs) {
    const gen = await openpgp.generateKey({ type: "curve25519", userIDs: [s.uid], format: "armored" });
    const info = await pgp.inspectPublicKey(gen.publicKey);
    expect(info.name).toBe(s.expectedName);
    expect(info.email).toBe(s.expectedEmail);
    uidCases.push({
      label: s.label,
      publicKey: gen.publicKey,
      fingerprint: info.fingerprint,
      keyId: info.keyId,
      expectedName: s.expectedName,
      expectedEmail: s.expectedEmail,
    });
  }

  const protectedFromPlain = await pgp.changePassphrase(bob.privateKey, "", "BobAdded#1");
  const changedPassKey = await pgp.changePassphrase(protectedFromPlain, "BobAdded#1", "BobRotated#2");
  const strippedToPlain = await pgp.changePassphrase(changedPassKey, "BobRotated#2", "");

  const ctxJson = pgp.encodePgpContext({
    text: "上下文密文\n第二行🕊️",
    from: `  ${alice.fingerprint.toUpperCase()}  `,
    roomId: "room-phase3",
    msgId: "MSG-PHASE3-001",
    recipients: [bob.fingerprint, carol.fingerprint, bob.fingerprint],
    ts: 1_734_400_000_000,
  });

  await pgp.unlockIdentity(alice.privateKey, alice.passphrase);
  const singleCjk = "你好，密鸽🕊️！\nline2\r\nline3\n";
  const singleCjkCt = await pgp.encryptFor(singleCjk, bob.publicKey);
  const singleMixedCr = "x\r\ny\nz\rw";
  const singleMixedCrCt = await pgp.encryptFor(singleMixedCr, bob.publicKey);
  const singleEmptyCt = await pgp.encryptFor("", carol.publicKey);
  const singleCtxCt = await pgp.encryptFor(ctxJson, carol.publicKey);
  const multiMixedPlain = "群组混合曲线测试 Curve25519 + P-256\nlineB";
  const multiMixedCt = await pgp.encryptForMany(multiMixedPlain, [
    alice.publicKey,
    bob.publicKey,
    carol.publicKey,
    dave.publicKey,
  ]);

  // A13 backward-compatibility vectors: legacy openpgp.js Text packets containing lone `\r` (uncompressed & ZLIB)
  const alicePrivRaw = await openpgp.decryptKey({
    privateKey: await openpgp.readPrivateKey({ armoredKey: alice.privateKey }),
    passphrase: alice.passphrase,
  });
  const bobPubRaw = await openpgp.readKey({ armoredKey: bob.publicKey });
  const legacyTextPlain = "x\r\ny\nz\rw";
  const legacyTextUncompCt = (await openpgp.encrypt({
    message: await openpgp.createMessage({ text: legacyTextPlain }),
    encryptionKeys: bobPubRaw,
    signingKeys: alicePrivRaw,
    format: "binary",
  })) as Uint8Array;
  const legacyTextZlibCt = (await openpgp.encrypt({
    message: await openpgp.createMessage({ text: legacyTextPlain }),
    encryptionKeys: bobPubRaw,
    signingKeys: alicePrivRaw,
    config: { preferredCompressionAlgorithm: openpgp.enums.compression.zlib },
    format: "binary",
  })) as Uint8Array;

  const bindingPayload = bundlePgpBindingPayload({
    v: 2,
    pgpFpr: alice.fingerprint,
    edPk: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
    mldsaPk: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
    kemPk: "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=",
    xPk: "DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD=",
    gen: 1,
  });
  const bindingSig = await pgp.signDetachedB64(bindingPayload);
  const relayAuth = new TextEncoder().encode(`pigeon-auth:${alice.fingerprint}:nonce-phase3-abc123`);
  const relayAuthSig = await pgp.signDetachedWithPrivateKeyB64(relayAuth, alice.privateKey, alice.passphrase);
  pgp.lockIdentity();

  await pgp.unlockIdentity(carol.privateKey, carol.passphrase);
  const singleBom = "\uFEFF\uFEFFdouble-bom-and-mid\uFEFFbom";
  const singleBomCt = await pgp.encryptFor(singleBom, dave.publicKey);
  const relayRegP256 = new TextEncoder().encode(`pigeon-register:${carol.fingerprint}:nonce-p256-xyz789`);
  const relayRegP256Sig = await pgp.signDetachedB64(relayRegP256);
  pgp.lockIdentity();

  const bobPrivObj = await openpgp.readPrivateKey({ armoredKey: bob.privateKey });
  const unencSigned = (await openpgp.sign({
    message: await openpgp.createMessage({ text: "unencrypted-signed-peek" }),
    signingKeys: bobPrivObj,
    format: "binary",
  })) as Uint8Array;

  const ctxDecoded = pgp.decodePgpContext(ctxJson);
  const extraCtxRaw = '{"v":1,"magic":"PIGEON_CTX_V1","text":"hi","from":"aa","ts":1734400000000,"extraField":99}';
  const extraCtxDecoded = pgp.decodePgpContext(extraCtxRaw);
  const snAliceBob = await pgp.safetyNumber(alice.fingerprint, bob.fingerprint);
  const snUnicode = await pgp.safetyNumber("AΣ 0123", "FFFF 9999");

  return {
    producer: "ts-openpgp-v6-phase3",
    openpgpVersion: openpgp.config.versionString,
    keys: {
      aliceCurve25519Protected: alice,
      bobCurve25519Plain: bob,
      carolP256Protected: carol,
      daveP256Plain: dave,
    },
    uidCases,
    passphraseChanges: {
      fingerprint: bob.fingerprint,
      protectedFromPlain,
      protectedFromPlainPass: "BobAdded#1",
      changedPassKey,
      changedPassNew: "BobRotated#2",
      changedPassOld: "BobAdded#1",
      strippedToPlain,
    },
    messages: [
      {
        label: "single_curve25519_cjk_emoji_crlf",
        senderLabel: "aliceCurve25519Protected",
        recipientLabels: ["bobCurve25519Plain"],
        plaintextInput: singleCjk,
        // A13: Binary UTF-8 framing preserves CRLF verbatim
        expectedDecryptedText: singleCjk,
        binaryB64: u8ToB64(singleCjkCt),
        expectedSignerKeyId: alice.keyId,
        isContextPayload: false,
      },
      {
        label: "single_mixed_crlf_lf_lone_cr",
        senderLabel: "aliceCurve25519Protected",
        recipientLabels: ["bobCurve25519Plain"],
        plaintextInput: singleMixedCr,
        expectedDecryptedText: singleMixedCr,
        binaryB64: u8ToB64(singleMixedCrCt),
        expectedSignerKeyId: alice.keyId,
        isContextPayload: false,
      },
      {
        label: "legacy_text_packet_lone_cr_uncompressed",
        senderLabel: "aliceCurve25519Protected",
        recipientLabels: ["bobCurve25519Plain"],
        plaintextInput: legacyTextPlain,
        expectedDecryptedText: "x\ny\nz\rw",
        binaryB64: u8ToB64(legacyTextUncompCt),
        expectedSignerKeyId: alice.keyId,
        isContextPayload: false,
      },
      {
        label: "legacy_text_packet_lone_cr_zlib",
        senderLabel: "aliceCurve25519Protected",
        recipientLabels: ["bobCurve25519Plain"],
        plaintextInput: legacyTextPlain,
        expectedDecryptedText: "x\ny\nz\rw",
        binaryB64: u8ToB64(legacyTextZlibCt),
        expectedSignerKeyId: alice.keyId,
        isContextPayload: false,
      },
      {
        label: "single_curve25519_to_p256_empty",
        senderLabel: "aliceCurve25519Protected",
        recipientLabels: ["carolP256Protected"],
        plaintextInput: "",
        expectedDecryptedText: "",
        binaryB64: u8ToB64(singleEmptyCt),
        expectedSignerKeyId: alice.keyId,
        isContextPayload: false,
      },
      {
        label: "single_p256_bom",
        senderLabel: "carolP256Protected",
        recipientLabels: ["daveP256Plain"],
        plaintextInput: singleBom,
        // A13: Binary UTF-8 framing preserves leading BOMs verbatim
        expectedDecryptedText: singleBom,
        binaryB64: u8ToB64(singleBomCt),
        expectedSignerKeyId: carol.keyId,
        isContextPayload: false,
      },
      {
        label: "single_ctx_v1_payload",
        senderLabel: "aliceCurve25519Protected",
        recipientLabels: ["carolP256Protected"],
        plaintextInput: ctxJson,
        expectedDecryptedText: ctxJson,
        binaryB64: u8ToB64(singleCtxCt),
        expectedSignerKeyId: alice.keyId,
        isContextPayload: true,
      },
      {
        label: "multi_recipient_mixed_curve25519_and_p256",
        senderLabel: "aliceCurve25519Protected",
        recipientLabels: [
          "aliceCurve25519Protected",
          "bobCurve25519Plain",
          "carolP256Protected",
          "daveP256Plain",
        ],
        plaintextInput: multiMixedPlain,
        expectedDecryptedText: multiMixedPlain,
        binaryB64: u8ToB64(multiMixedCt),
        expectedSignerKeyId: alice.keyId,
        isContextPayload: false,
      },
    ],
    detachedSigs: [
      {
        label: "bundle_v2_pgp_binding",
        signerLabel: "aliceCurve25519Protected",
        dataB64: u8ToB64(bindingPayload),
        sigB64: bindingSig,
      },
      {
        label: "pigeon_relay_auth_curve25519",
        signerLabel: "aliceCurve25519Protected",
        dataB64: u8ToB64(relayAuth),
        sigB64: relayAuthSig,
      },
      {
        label: "pigeon_relay_register_p256",
        signerLabel: "carolP256Protected",
        dataB64: u8ToB64(relayRegP256),
        sigB64: relayRegP256Sig,
      },
    ],
    unencryptedSigned: {
      signerLabel: "bobCurve25519Plain",
      expectedSignerKeyId: bob.keyId,
      binaryB64: u8ToB64(unencSigned),
    },
    contextCases: [
      {
        label: "valid_context_payload",
        encoded: ctxJson,
        expectedText: ctxDecoded.text,
        expectedCtx: ctxDecoded.ctx,
      },
      {
        label: "plain_text_fallback",
        encoded: "just plain text",
        expectedText: "just plain text",
        expectedCtx: null,
      },
      {
        label: "invalid_version_fallback",
        encoded: '{"v":2,"magic":"PIGEON_CTX_V1","text":"bad","from":"a","ts":1}',
        expectedText: '{"v":2,"magic":"PIGEON_CTX_V1","text":"bad","from":"a","ts":1}',
        expectedCtx: null,
      },
      {
        label: "missing_ts_fallback",
        encoded: '{"v":1,"magic":"PIGEON_CTX_V1","text":"no-ts","from":"a"}',
        expectedText: '{"v":1,"magic":"PIGEON_CTX_V1","text":"no-ts","from":"a"}',
        expectedCtx: null,
      },
      {
        label: "string_ts_fallback",
        encoded: '{"v":1,"magic":"PIGEON_CTX_V1","text":"str-ts","from":"a","ts":"123"}',
        expectedText: '{"v":1,"magic":"PIGEON_CTX_V1","text":"str-ts","from":"a","ts":"123"}',
        expectedCtx: null,
      },
      {
        label: "extra_fields_stripped",
        encoded: extraCtxRaw,
        expectedText: extraCtxDecoded.text,
        expectedCtx: extraCtxDecoded.ctx,
      },
    ],
    safetyNumbers: [
      { fprA: alice.fingerprint, fprB: bob.fingerprint, expected: snAliceBob },
      {
        fprA: `  ${bob.fingerprint.toUpperCase()}  `,
        fprB: `${alice.fingerprint.slice(0, 20)} ${alice.fingerprint.slice(20)}`,
        expected: snAliceBob,
      },
      { fprA: "AΣ 0123", fprB: "FFFF 9999", expected: snUnicode },
    ],
  };
}

async function verifyFixtureInTs(fix: Phase3Fixture): Promise<void> {
  const allKeys = [
    fix.keys.aliceCurve25519Protected,
    fix.keys.bobCurve25519Plain,
    fix.keys.carolP256Protected,
    fix.keys.daveP256Plain,
  ];

  // 1) Key inspection, binary conversion, import, verifyPassphraseLocal, P0-01 negative classification
  for (const k of allKeys) {
    const info = await pgp.inspectPublicKey(k.publicKey);
    expect(info.fingerprint).toBe(k.fingerprint);
    expect(info.keyId).toBe(k.keyId);
    expect(info.name).toBe(k.name);
    expect(info.email).toBe(k.email);
    await expect(pgp.inspectPublicKey(k.privateKey)).rejects.toThrow();

    const pubBin = b64ToU8(k.binaryPublicKeyB64);
    const privBin = b64ToU8(k.binaryPrivateKeyB64);
    const rePub = await pgp.binaryPublicKeyToArmored(pubBin);
    expect((await pgp.inspectPublicKey(rePub)).fingerprint).toBe(k.fingerprint);
    await expect(pgp.binaryPublicKeyToArmored(privBin)).rejects.toThrow();
    const rePriv = await pgp.binaryPrivateKeyToArmored(privBin);
    await pgp.verifyPassphraseLocal(rePriv, k.passphrase);
    await expect(pgp.binaryPrivateKeyToArmored(pubBin)).rejects.toThrow();

    const imp = await pgp.importIdentity(k.privateKey, k.passphrase);
    expect(imp.fingerprint).toBe(k.fingerprint);
    expect(imp.hasPassphrase).toBe(k.hasPassphrase);
    expect(imp.name).toBe(k.name);
    expect(imp.email).toBe(k.email);
    expect((await pgp.inspectPublicKey(imp.publicKey)).fingerprint).toBe(k.fingerprint);

    if (k.hasPassphrase) {
      await expect(pgp.verifyPassphraseLocal(k.privateKey, "wrong-pass-xyz")).rejects.toThrow(
        pgp.PassphraseMismatchError,
      );
      await expect(pgp.verifyPassphraseLocal(k.privateKey, "")).rejects.toThrow(
        pgp.PassphraseMismatchError,
      );
      await expect(pgp.importIdentity(k.privateKey, "wrong-pass-xyz")).rejects.toThrow(
        pgp.PassphraseMismatchError,
      );
    }

    // Corrupted / truncated / garbled / public-in-private must NEVER throw PassphraseMismatchError
    for (const badArmor of [
      k.publicKey,
      k.privateKey.slice(0, Math.floor(k.privateKey.length / 2)),
      garbleArmorBody(k.privateKey),
    ]) {
      let caught: unknown = null;
      try {
        await pgp.verifyPassphraseLocal(badArmor, k.passphrase);
      } catch (err) {
        caught = err;
      }
      expect(caught).toBeInstanceOf(Error);
      expect(pgp.isPassphraseMismatchError(caught)).toBe(false);
    }
  }

  // 2) UID cases
  for (const u of fix.uidCases) {
    const info = await pgp.inspectPublicKey(u.publicKey);
    expect(info.fingerprint).toBe(u.fingerprint);
    expect(info.keyId).toBe(u.keyId);
    expect(info.name).toBe(u.expectedName);
    expect(info.email).toBe(u.expectedEmail);
  }

  // 3) Passphrase changes generated by peer runtime
  const pc = fix.passphraseChanges;
  await pgp.verifyPassphraseLocal(pc.protectedFromPlain, pc.protectedFromPlainPass);
  await expect(pgp.verifyPassphraseLocal(pc.protectedFromPlain, "")).rejects.toThrow(pgp.PassphraseMismatchError);
  await pgp.verifyPassphraseLocal(pc.changedPassKey, pc.changedPassNew);
  await expect(pgp.verifyPassphraseLocal(pc.changedPassKey, pc.changedPassOld)).rejects.toThrow(
    pgp.PassphraseMismatchError,
  );
  const strippedImp = await pgp.importIdentity(pc.strippedToPlain, "");
  expect(strippedImp.hasPassphrase).toBe(false);
  expect(strippedImp.fingerprint).toBe(pc.fingerprint);

  // Also test changePassphrase in TS on peer-generated key
  const tsReEnc = await pgp.changePassphrase(
    fix.keys.aliceCurve25519Protected.privateKey,
    fix.keys.aliceCurve25519Protected.passphrase,
    "TsRotated#88",
  );
  await pgp.verifyPassphraseLocal(tsReEnc, "TsRotated#88");
  await expect(
    pgp.verifyPassphraseLocal(tsReEnc, fix.keys.aliceCurve25519Protected.passphrase),
  ).rejects.toThrow(pgp.PassphraseMismatchError);

  // 4) Single & multi-recipient decryption + signature verification
  for (const m of fix.messages) {
    const sender = keyByLabel(fix.keys, m.senderLabel);
    const wrongVerifier = m.senderLabel === "daveP256Plain" ? fix.keys.aliceCurve25519Protected : fix.keys.daveP256Plain;
    const ct = b64ToU8(m.binaryB64);
    expect(await pgp.peekSignerKeyId(ct)).toBeNull();

    for (const recipLabel of m.recipientLabels) {
      const recip = keyByLabel(fix.keys, recipLabel);
      await pgp.unlockIdentity(recip.privateKey, recip.passphrase);
      try {
        const ok = await pgp.decryptFrom(ct, sender.publicKey);
        expect(ok.text).toBe(m.expectedDecryptedText);
        expect(ok.signatureOk).toBe(true);
        expect(ok.signerKeyId).toBe(m.expectedSignerKeyId);

        const wrong = await pgp.decryptFrom(ct, wrongVerifier.publicKey);
        expect(wrong.signatureOk).toBe(false);
        expect(wrong.signerKeyId).toBe(m.expectedSignerKeyId);

        const none = await pgp.decryptFrom(ct, null);
        expect(none.signatureOk).toBe(false);
        expect(none.signerKeyId).toBe(m.expectedSignerKeyId);

        await expect(pgp.decryptFrom(ct, sender.privateKey)).rejects.toThrow();

        if (m.isContextPayload) {
          const decoded = pgp.decodePgpContext(ok.text);
          expect(decoded.ctx).not.toBeNull();
          expect(decoded.text).toBe("上下文密文\n第二行🕊️");
        }
      } finally {
        pgp.lockIdentity();
      }
    }
  }

  // 5) Detached signatures
  for (const d of fix.detachedSigs) {
    const signer = keyByLabel(fix.keys, d.signerLabel);
    const other = d.signerLabel === "daveP256Plain" ? fix.keys.aliceCurve25519Protected : fix.keys.daveP256Plain;
    const data = b64ToU8(d.dataB64);
    expect(await pgp.verifyDetachedB64(data, d.sigB64, signer.publicKey)).toBe(true);
    const tampered = new Uint8Array(data.length + 1);
    tampered.set(data, 0);
    tampered[data.length] = 0xff;
    expect(await pgp.verifyDetachedB64(tampered, d.sigB64, signer.publicKey)).toBe(false);
    expect(await pgp.verifyDetachedB64(data, d.sigB64, other.publicKey)).toBe(false);
    expect(await pgp.verifyDetachedB64(data, d.sigB64, signer.privateKey)).toBe(false);
    expect(await pgp.verifyDetachedB64(data, `${d.sigB64} `, signer.publicKey)).toBe(false);
  }

  // 6) peekSignerKeyId on unencrypted signed & malformed bytes
  expect(await pgp.peekSignerKeyId(b64ToU8(fix.unencryptedSigned.binaryB64))).toBe(
    fix.unencryptedSigned.expectedSignerKeyId,
  );
  expect(await pgp.peekSignerKeyId(new TextEncoder().encode("not-valid-openpgp"))).toBeNull();

  // 7) Context cases
  for (const c of fix.contextCases) {
    const dec = pgp.decodePgpContext(c.encoded);
    expect(dec.text).toBe(c.expectedText);
    expect(dec.ctx).toEqual(c.expectedCtx);
  }

  // 8) Safety Number v1
  for (const sn of fix.safetyNumbers) {
    expect(await pgp.safetyNumber(sn.fprA, sn.fprB)).toBe(sn.expected);
    expect(await pgp.safetyNumber(sn.fprB, sn.fprA)).toBe(sn.expected);
  }
}

describe("pigeon-core Phase 3 bidirectional openpgp.js v6 <-> rPGP interop & native IPC isolation", () => {
  afterEach(async () => {
    pgp.lockIdentity();
    setNativeBridge(null);
    await pgp.initNativeSession(true);
  });

  it("verifies (and optionally regenerates) TypeScript Phase 3 golden vectors", async () => {
    if (getEnv("REGENERATE_TS_PHASE3_VECTORS") === "1") {
      const generated = await generateTsPhase3Fixture();
      await verifyFixtureInTs(generated);
      await writeTsPhase3FixtureFile(generated);
      return;
    }
    const fix = tsPhase3VectorsJson as unknown as Phase3Fixture;
    expect(fix.producer).toBe("ts-openpgp-v6-phase3");
    await verifyFixtureInTs(fix);
  }, 60000);

  it("verifies Rust-generated Phase 3 golden vectors in TypeScript (openpgp.js v6)", async () => {
    const fix = rustPhase3VectorsJson as unknown as Phase3Fixture;
    expect(fix.producer).toBe("rust-pigeon-core-phase3");
    await verifyFixtureInTs(fix);
  }, 60000);

  it("enforces fail-closed native Tauri IPC (zero silent openpgp.js fallback) and P0-01 error separation", async () => {
    const mockDb = createMockTauriDb();
    const fix = rustPhase3VectorsJson as unknown as Phase3Fixture;
    const alice = fix.keys.aliceCurve25519Protected;

    // 1) IPC error must propagate fail-closed (never silently fall back to openpgp.js)
    setNativeBridge(async (cmd) => {
      if (cmd === "core_pgp_init_session") return { rendererId: "r_fault", floor: 1, sessionRev: 1, pqSessionRev: 1 };
      if (cmd === "core_pgp_lock") return { floor: 999999, sessionRev: 2, pqSessionRev: 2 };
      throw new Error(`simulated native fault on ${cmd}`);
    });
    await pgp.initNativeSession(true);
    await expect(pgp.inspectPublicKey(alice.publicKey)).rejects.toThrow("simulated native fault on core_pgp_inspect_public_key");
    await expect(pgp.verifyPassphraseLocal(alice.privateKey, alice.passphrase)).rejects.toThrow(
      "simulated native fault on core_pgp_verify_passphrase",
    );
    await expect(pgp.safetyNumber(alice.fingerprint, alice.fingerprint)).rejects.toThrow(
      "simulated native fault on core_pgp_safety_number_v1",
    );
    await expect(pgp.verifyDetachedB64(new Uint8Array([1, 2]), "AAAA", alice.publicKey)).rejects.toThrow(
      "simulated native fault on core_pgp_verify_detached",
    );
    await expect(pgp.peekSignerKeyId(new Uint8Array([1, 2]))).rejects.toThrow(
      "simulated native fault on core_pgp_peek_signer_key_id",
    );

    // 2) Malformed IPC return shapes must reject fail-closed
    setNativeBridge(async (cmd) => {
      if (cmd === "core_pgp_init_session") return { rendererId: "r_malformed", floor: 1, sessionRev: 1, pqSessionRev: 1 };
      if (cmd === "core_pgp_lock") return { floor: 999999, sessionRev: 2, pqSessionRev: 2 };
      if (cmd === "core_pgp_verify_detached") return "true"; // non-boolean
      if (cmd === "core_pgp_safety_number_v1") return "not-60-digits";
      if (cmd === "core_pgp_verify_passphrase") return { status: "unknown_variant" };
      if (cmd === "core_pgp_inspect_public_key") return { fingerprint: "bad", name: "", email: "", keyId: "BAD" };
      return null;
    });
    await pgp.initNativeSession(true);
    await expect(pgp.verifyDetachedB64(new Uint8Array([1]), "AAAA", alice.publicKey)).rejects.toThrow("非布尔值");
    await expect(pgp.safetyNumber(alice.fingerprint, alice.fingerprint)).rejects.toThrow("安全码格式");
    await expect(pgp.verifyPassphraseLocal(alice.privateKey, alice.passphrase)).rejects.toThrow("未知或损坏");
    await expect(pgp.inspectPublicKey(alice.publicKey)).rejects.toThrow("无效的 公钥指纹");

    // 3) P0-01 classification through native mockTauriDb IPC: wrong passphrase -> PassphraseMismatchError, corrupted -> plain Error
    setNativeBridge(mockDb.invoke);
    await pgp.initNativeSession(true);
    await expect(pgp.verifyPassphraseLocal(alice.privateKey, "wrong-pass")).rejects.toThrow(
      pgp.PassphraseMismatchError,
    );
    let corruptedErr: unknown = null;
    try {
      await pgp.verifyPassphraseLocal(alice.publicKey, alice.passphrase);
    } catch (e) {
      corruptedErr = e;
    }
    expect(corruptedErr).toBeInstanceOf(Error);
    expect(pgp.isPassphraseMismatchError(corruptedErr)).toBe(false);
    // verifyPassphraseLocal is stateless: must leave 0 staged handles
    expect(mockDb.db.pgpSessionStatus().stagedCount).toBe(0);
  }, 60000);

  it("enforces Rust-resident session isolation, stale lockGen rejection, and discardLocalPrivateKey cleanup", async () => {
    const fix = rustPhase3VectorsJson as unknown as Phase3Fixture;
    const alice = fix.keys.aliceCurve25519Protected;
    const bob = fix.keys.bobCurve25519Plain;

    const mockDb = createMockTauriDb();
    setNativeBridge(mockDb.invoke);
    await pgp.initNativeSession(true);

    // 1) Stage decrypt returns opaque native handle (NO private key object in JS!)
    const handle = await pgp.decryptPrivateKeyLocal(alice.privateKey, alice.passphrase);
    expect(handle.kind).toBe("native");
    expect("key" in handle).toBe(false);
    expect(pgp.isUnlocked()).toBe(false);
    expect(mockDb.db.pgpSessionStatus().unlocked).toBe(false);
    expect(mockDb.db.pgpSessionStatus().stagedCount).toBe(1);

    // Staged signing & encrypting work before commit
    const sig = await pgp.signDetachedB64WithKey(new TextEncoder().encode("staged-bind"), handle);
    expect(await pgp.verifyDetachedB64(new TextEncoder().encode("staged-bind"), sig, alice.publicKey)).toBe(true);
    const ctStaged = await pgp.encryptAndSignWithKey("hello-from-staged", bob.publicKey, handle);
    expect(ctStaged.byteLength).toBeGreaterThan(0);

    // 2) Lock invalidates staged handle -> commit / sign / encrypt MUST fail closed
    await pgp.lockIdentityAsync();
    expect(mockDb.db.pgpSessionStatus().stagedCount).toBe(0);
    await expect(pgp.commitUnlockedPrivateKey(handle)).rejects.toThrow("已锁定");
    await expect(pgp.signDetachedB64WithKey(new Uint8Array([1, 2, 3]), handle)).rejects.toThrow("已锁定");
    await expect(pgp.encryptAndSignWithKey("stale", bob.publicKey, handle)).rejects.toThrow("已锁定");
    expect(pgp.isUnlocked()).toBe(false);

    // 3) Stage + explicit discardLocalPrivateKey leaves stagedCount == 0
    const handleToDiscard = await pgp.decryptPrivateKeyLocal(alice.privateKey, alice.passphrase);
    expect(mockDb.db.pgpSessionStatus().stagedCount).toBe(1);
    await pgp.discardLocalPrivateKey(handleToDiscard);
    expect(mockDb.db.pgpSessionStatus().stagedCount).toBe(0);

    // 4) Full native lifecycle: stage -> commit -> encryptFor -> lock -> unlock Bob -> decryptFrom
    const aliceH = await pgp.decryptPrivateKeyLocal(alice.privateKey, alice.passphrase);
    await pgp.commitUnlockedPrivateKey(aliceH);
    expect(pgp.isUnlocked()).toBe(true);
    expect(pgp.unlockedFpr()).toBe(alice.fingerprint);
    expect(mockDb.db.pgpSessionStatus().unlocked).toBe(true);
    expect(mockDb.db.pgpSessionStatus().stagedCount).toBe(0);

    const ct = await pgp.encryptFor("原生桥接密文测试", bob.publicKey);
    await pgp.lockIdentityAsync();
    expect(pgp.isUnlocked()).toBe(false);
    expect(mockDb.db.pgpSessionStatus().unlocked).toBe(false);
    await expect(pgp.encryptFor("should-fail", bob.publicKey)).rejects.toThrow("未解锁");

    await pgp.unlockIdentity(bob.privateKey, "");
    const dec = await pgp.decryptFrom(ct, alice.publicKey);
    expect(dec.text).toBe("原生桥接密文测试");
    expect(dec.signatureOk).toBe(true);
    expect(dec.signerKeyId).toBe(alice.keyId);

    // 5) Full fixture verification executed end-to-end THROUGH native IPC bridge!
    await pgp.lockIdentityAsync();
    await verifyFixtureInTs(fix);
    expect(mockDb.db.pgpSessionStatus().stagedCount).toBe(0);
  }, 60000);

  it("R2-P1-06 & R2-P2-03: enforces strict Web identity validation parity and bounded Base64 preflight before atob", async () => {
    const fix = rustPhase3VectorsJson as unknown as Phase3Fixture;
    const cases = [
      { label: "curve25519-protected", k: fix.keys.aliceCurve25519Protected },
      { label: "p256-protected", k: fix.keys.carolP256Protected },
    ];

    // 1) R2-P1-06: Web (openpgp.js) MUST reject trailing suffix, concatenated armor, and stripped encryption subkey
    setNativeBridge(null);
    for (const { label, k } of cases) {
      const trailingSuffix = `${k.privateKey}\nTRAILING_JUNK`;
      const concatenated = `${k.privateKey}\n${k.privateKey}`;
      // Strip encryption subkey by extracting only primary key + user packets via openpgp
      const parsedPriv = await openpgp.readPrivateKey({ armoredKey: k.privateKey });
      const strippedPackets = new openpgp.PacketList();
      for (const pkt of parsedPriv.toPacketList()) {
        const tag = (pkt.constructor as { tag?: number }).tag;
        if (tag === openpgp.enums.packet.secretSubkey || tag === openpgp.enums.packet.publicSubkey) {
          break;
        }
        strippedPackets.push(pkt);
      }
      const strippedArmor = openpgp.armor(openpgp.enums.armor.privateKey, strippedPackets.write());

      for (const [kind, badArmor] of [
        ["trailing-suffix", trailingSuffix],
        ["concatenated-block", concatenated],
        ["stripped-subkey", strippedArmor],
      ] as const) {
        for (const fn of [
          () => pgp.importIdentity(badArmor, k.passphrase),
          () => pgp.decryptPrivateKeyLocal(badArmor, k.passphrase),
          () => pgp.verifyPassphraseLocal(badArmor, k.passphrase),
          () => pgp.changePassphrase(badArmor, k.passphrase, "NewPass#99"),
        ]) {
          let err: unknown = null;
          try {
            await fn();
          } catch (e) {
            err = e;
          }
          expect(err, `Web must reject ${label}/${kind}`).toBeInstanceOf(Error);
          expect(pgp.isPassphraseMismatchError(err), `${label}/${kind} must not be PassphraseMismatchError`).toBe(false);
        }
      }
    }

    // 2) R2-P2-03: Oversized native ciphertext Base64 reply rejects BEFORE calling atob!
    const alice = fix.keys.aliceCurve25519Protected;
    const bob = fix.keys.bobCurve25519Plain;
    const oversizedB64 = "A".repeat(44_739_248); // > ceil(32 MiB / 3) * 4 = 44,739,244
    const atobSpy = vi.spyOn(globalThis, "atob");
    try {
      setNativeBridge(async (cmd, args) => {
        if (cmd === "core_pgp_init_session") return { rendererId: "r_b64_bound", floor: 1, sessionRev: 1, pqSessionRev: 1 };
        if (cmd === "core_pgp_stage_decrypt") {
          return {
            status: "ok",
            value: { handleId: "h_1", fingerprint: alice.fingerprint, lockGen: Number(args?.lockGen ?? 1), stageSeq: 1 },
          };
        }
        if (cmd === "core_pgp_commit_staged") {
          return { fingerprint: alice.fingerprint, sessionRev: Number(args?.expectedSessionRev ?? 1) + 1 };
        }
        if (cmd === "core_pgp_encrypt_for") return oversizedB64;
        if (cmd === "core_pgp_lock") return { floor: 999999, sessionRev: 99, pqSessionRev: 2 };
        return null;
      });
      await pgp.initNativeSession(true);
      await pgp.unlockIdentity(alice.privateKey, alice.passphrase);
      atobSpy.mockClear();
      await expect(pgp.encryptFor("hello", bob.publicKey)).rejects.toThrow(/超过长度上限/);
      expect(atobSpy).not.toHaveBeenCalled();
    } finally {
      atobSpy.mockRestore();
      setNativeBridge(null);
    }
  }, 60000);

  it("R3-P1-01: Web binaryPrivateKeyToArmored and binaryPublicKeyToArmored enforce exact single complete key and full byte consumption", async () => {
    const fix = rustPhase3VectorsJson as unknown as Phase3Fixture;
    setNativeBridge(null);

    const allProfiles = [
      fix.keys.aliceCurve25519Protected,
      fix.keys.bobCurve25519Plain,
      fix.keys.carolP256Protected,
      fix.keys.daveP256Plain,
    ];
    const privBins: Uint8Array[] = [];
    const pubBins: Uint8Array[] = [];

    for (const k of allProfiles) {
      const privKey = await openpgp.readPrivateKey({ armoredKey: k.privateKey });
      const pubKey = await openpgp.readKey({ armoredKey: k.publicKey });
      const privBytes = privKey.write();
      const pubBytes = pubKey.write();
      privBins.push(privBytes);
      pubBins.push(pubBytes);

      // Valid single-key controls must pass
      const roundtripPrivArmor = await pgp.binaryPrivateKeyToArmored(privBytes);
      expect(roundtripPrivArmor).toContain("BEGIN PGP PRIVATE KEY BLOCK");
      const roundtripPubArmor = await pgp.binaryPublicKeyToArmored(pubBytes);
      expect(roundtripPubArmor).toContain("BEGIN PGP PUBLIC KEY BLOCK");

      // 1) Doubled identical private key MUST reject
      const doubled = new Uint8Array(privBytes.length * 2);
      doubled.set(privBytes, 0);
      doubled.set(privBytes, privBytes.length);
      await expect(pgp.binaryPrivateKeyToArmored(doubled)).rejects.toThrow();

      // 2) Private key + trailing public key MUST reject
      const privPlusPub = new Uint8Array(privBytes.length + pubBytes.length);
      privPlusPub.set(privBytes, 0);
      privPlusPub.set(pubBytes, privBytes.length);
      await expect(pgp.binaryPrivateKeyToArmored(privPlusPub)).rejects.toThrow();

      // 3) Trailing garbage byte MUST reject
      const withTrailing = new Uint8Array(privBytes.length + 1);
      withTrailing.set(privBytes, 0);
      withTrailing[privBytes.length] = 0x2a;
      await expect(pgp.binaryPrivateKeyToArmored(withTrailing)).rejects.toThrow();

      // 4) Truncated packet MUST reject
      await expect(pgp.binaryPrivateKeyToArmored(privBytes.subarray(0, privBytes.length - 3))).rejects.toThrow();

      // 5) Stripped encryption subkey binary MUST reject
      const strippedPackets = new openpgp.PacketList();
      for (const pkt of privKey.toPacketList()) {
        const tag = (pkt.constructor as { tag?: number }).tag;
        if (tag === openpgp.enums.packet.secretSubkey || tag === openpgp.enums.packet.publicSubkey) break;
        strippedPackets.push(pkt);
      }
      await expect(pgp.binaryPrivateKeyToArmored(strippedPackets.write())).rejects.toThrow();

      // 6) Public converter rejects doubled public key & private key bytes
      const doubledPub = new Uint8Array(pubBytes.length * 2);
      doubledPub.set(pubBytes, 0);
      doubledPub.set(pubBytes, pubBytes.length);
      await expect(pgp.binaryPublicKeyToArmored(doubledPub)).rejects.toThrow();
      await expect(pgp.binaryPublicKeyToArmored(privBytes)).rejects.toThrow();
    }

    // 7) Mixed distinct private key pairings & private + unrelated public cert MUST all reject
    for (let i = 0; i < privBins.length; i++) {
      const a = privBins[i];
      const b = privBins[(i + 1) % privBins.length];
      const mixed = new Uint8Array(a.length + b.length);
      mixed.set(a, 0);
      mixed.set(b, a.length);
      await expect(pgp.binaryPrivateKeyToArmored(mixed)).rejects.toThrow();

      const otherPub = pubBins[(i + 1) % pubBins.length];
      const privPlusOtherPub = new Uint8Array(a.length + otherPub.length);
      privPlusOtherPub.set(a, 0);
      privPlusOtherPub.set(otherPub, a.length);
      await expect(pgp.binaryPrivateKeyToArmored(privPlusOtherPub)).rejects.toThrow();
    }

    // 8) R4: Explicit reserved Tag-0 packet guard (standalone and appended, old & new header formats)
    const tag0Frames = [
      new Uint8Array([0x80, 0x00]),
      new Uint8Array([0xc0, 0x00]),
      new Uint8Array([0xc0, 0x01, 0xaa]),
    ];
    for (const frame of tag0Frames) {
      await expect(pgp.binaryPrivateKeyToArmored(frame)).rejects.toThrow(/标签 0/);
      await expect(pgp.binaryPublicKeyToArmored(frame)).rejects.toThrow(/标签 0/);

      const privPlusTag0 = new Uint8Array(privBins[0].length + frame.length);
      privPlusTag0.set(privBins[0], 0);
      privPlusTag0.set(frame, privBins[0].length);
      await expect(pgp.binaryPrivateKeyToArmored(privPlusTag0)).rejects.toThrow(/标签 0/);

      const pubPlusTag0 = new Uint8Array(pubBins[0].length + frame.length);
      pubPlusTag0.set(pubBins[0], 0);
      pubPlusTag0.set(frame, pubBins[0].length);
      await expect(pgp.binaryPublicKeyToArmored(pubPlusTag0)).rejects.toThrow(/标签 0/);
    }
  }, 60000);

  it("R5-P1-01: Web armored key paths reject single-block mixed, doubled, CRC-damaged, and Tag-0 armored keys across v4 and v6 profiles", async () => {
    setNativeBridge(null);

    function u8ToB64(bytes: Uint8Array): string {
      let s = "";
      for (let i = 0; i < bytes.length; i += 0x8000) {
        s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
      }
      return btoa(s);
    }

    function concatBytes(...parts: Uint8Array[]): Uint8Array {
      const total = parts.reduce((acc, p) => acc + p.length, 0);
      const out = new Uint8Array(total);
      let off = 0;
      for (const p of parts) {
        out.set(p, off);
        off += p.length;
      }
      return out;
    }

    function crc24B64(bytes: Uint8Array): string {
      let crc = 0xb704ce;
      for (let i = 0; i < bytes.length; i++) {
        crc ^= bytes[i] << 16;
        for (let b = 0; b < 8; b++) {
          crc <<= 1;
          if ((crc & 0x1000000) !== 0) crc ^= 0x1864cfb;
        }
      }
      crc &= 0xffffff;
      return u8ToB64(new Uint8Array([(crc >>> 16) & 0xff, (crc >>> 8) & 0xff, crc & 0xff]));
    }

    function buildSingleArmor(
      kind: "PUBLIC" | "PRIVATE",
      bytes: Uint8Array,
      opts?: { includeCrc?: boolean; headers?: string[]; eol?: "\n" | "\r\n"; corruptCrc?: boolean },
    ): string {
      const eol = opts?.eol ?? "\n";
      const b64 = u8ToB64(bytes);
      const wrapped = b64.match(/.{1,64}/g)?.join(eol) ?? "";
      const headerBlock = opts?.headers?.length ? opts.headers.join(eol) + eol : "";
      let crcLine = "";
      if (opts?.includeCrc !== false) {
        let crc = crc24B64(bytes);
        if (opts?.corruptCrc) {
          crc = (crc[0] === "A" ? "B" : "A") + crc.slice(1);
        }
        crcLine = `=${crc}${eol}`;
      }
      return `-----BEGIN PGP ${kind} KEY BLOCK-----${eol}${headerBlock}${eol}${wrapped}${eol}${crcLine}-----END PGP ${kind} KEY BLOCK-----${eol}`;
    }

    const fix = rustPhase3VectorsJson as unknown as Phase3Fixture;
    const extraGen = await Promise.all([
      openpgp.generateKey({
        type: "curve25519",
        userIDs: [{ name: "GcmV4", email: "gcm@pigeon.test" }],
        passphrase: "Pass#Gcm1",
        config: { aeadProtect: true, preferredAEADAlgorithm: openpgp.enums.aead.gcm },
      }),
      openpgp.generateKey({
        type: "ecc",
        curve: "nistP256",
        userIDs: [{ name: "OcbV4", email: "ocb@pigeon.test" }],
        passphrase: "Pass#Ocb1",
        config: { aeadProtect: true, preferredAEADAlgorithm: openpgp.enums.aead.ocb },
      }),
      openpgp.generateKey({
        type: "ecc",
        curve: "nistP256",
        userIDs: [{ name: "Argon2V4", email: "argon2@pigeon.test" }],
        passphrase: "Pass#Arg1",
        config: { aeadProtect: true, s2kType: openpgp.enums.s2k.argon2 },
      }),
      openpgp.generateKey({
        type: "curve25519",
        userIDs: [{ name: "V6C25519", email: "v6c@pigeon.test" }],
        passphrase: "Pass#V6C1",
        config: { v6Keys: true },
      }),
      openpgp.generateKey({
        type: "ecc",
        curve: "nistP256",
        userIDs: [{ name: "V6P256Aead", email: "v6p@pigeon.test" }],
        passphrase: "Pass#V6P1",
        config: { v6Keys: true, aeadProtect: true },
      }),
    ]);

    const profiles = [
      { label: "v4-c25519-prot", priv: fix.keys.aliceCurve25519Protected.privateKey, pub: fix.keys.aliceCurve25519Protected.publicKey, pass: fix.keys.aliceCurve25519Protected.passphrase, isV6: false },
      { label: "v4-c25519-plain", priv: fix.keys.bobCurve25519Plain.privateKey, pub: fix.keys.bobCurve25519Plain.publicKey, pass: "", isV6: false },
      { label: "v4-p256-prot", priv: fix.keys.carolP256Protected.privateKey, pub: fix.keys.carolP256Protected.publicKey, pass: fix.keys.carolP256Protected.passphrase, isV6: false },
      { label: "v4-p256-plain", priv: fix.keys.daveP256Plain.privateKey, pub: fix.keys.daveP256Plain.publicKey, pass: "", isV6: false },
      { label: "v4-c25519-gcm", priv: extraGen[0].privateKey, pub: extraGen[0].publicKey, pass: "Pass#Gcm1", isV6: false },
      { label: "v4-p256-ocb", priv: extraGen[1].privateKey, pub: extraGen[1].publicKey, pass: "Pass#Ocb1", isV6: false },
      { label: "v4-p256-argon2", priv: extraGen[2].privateKey, pub: extraGen[2].publicKey, pass: "Pass#Arg1", isV6: false },
      { label: "v6-c25519-prot", priv: extraGen[3].privateKey, pub: extraGen[3].publicKey, pass: "Pass#V6C1", isV6: true },
      { label: "v6-p256-aead", priv: extraGen[4].privateKey, pub: extraGen[4].publicKey, pass: "Pass#V6P1", isV6: true },
    ];

    const privBins: Uint8Array[] = [];
    const pubBins: Uint8Array[] = [];
    for (const p of profiles) {
      privBins.push((await openpgp.readPrivateKey({ armoredKey: p.priv })).write());
      pubBins.push((await openpgp.readKey({ armoredKey: p.pub })).write());
    }

    // Unlock Alice (Web) so encryptFor / encryptForMany / decryptFrom can be exercised cleanly
    await pgp.unlockIdentity(profiles[0].priv, profiles[0].pass);
    const sampleData = new TextEncoder().encode("r5-detached-verify-payload");
    const validSigB64 = await pgp.signDetachedB64(sampleData);
    const validCiphertext = await pgp.encryptFor("r5-secret-msg", profiles[0].pub);

    for (let i = 0; i < profiles.length; i++) {
      const p = profiles[i];
      const other = (i + 1) % profiles.length;
      const privBytes = privBins[i];
      const pubBytes = pubBins[i];

      // Valid controls: original armor (v4 with CRC-24, v6 without CRC-24) AND CRLF + headers
      const inspected = await pgp.inspectPublicKey(p.pub);
      expect(inspected.fingerprint.length).toBe(p.isV6 ? 64 : 40);
      const imported = await pgp.importIdentity(p.priv, p.pass);
      expect(imported.fingerprint).toBe(inspected.fingerprint);
      await expect(pgp.verifyPassphraseLocal(p.priv, p.pass)).resolves.toBeUndefined();

      const withHeadersAndCrlf = buildSingleArmor("PUBLIC", pubBytes, {
        includeCrc: !p.isV6,
        headers: ["Version: OpenPGP.js v6.3.1", "Comment: R5 CRLF control"],
        eol: "\r\n",
      });
      expect((await pgp.inspectPublicKey(withHeadersAndCrlf)).fingerprint).toBe(inspected.fingerprint);

      // Corrupted CRC-24 MUST reject on both public and private armor
      const badCrcPub = buildSingleArmor("PUBLIC", pubBytes, { includeCrc: true, corruptCrc: true });
      const badCrcPriv = buildSingleArmor("PRIVATE", privBytes, { includeCrc: true, corruptCrc: true });
      await expect(pgp.inspectPublicKey(badCrcPub)).rejects.toThrow(/CRC-24/);
      await expect(pgp.importIdentity(badCrcPriv, p.pass)).rejects.toThrow(/CRC-24/);

      // 1) Single-block armored private || own_public, private || unrelated_public, private || private, public || private, private || tag0
      const mixedPrivBinaries = [
        concatBytes(privBytes, pubBytes),
        concatBytes(privBytes, pubBins[other]),
        concatBytes(privBytes, privBytes),
        concatBytes(pubBytes, privBytes),
        concatBytes(privBytes, new Uint8Array([0xc0, 0x00])),
        concatBytes(privBytes, new Uint8Array([0x80, 0x01, 0xaa])),
      ];
      for (const mixed of mixedPrivBinaries) {
        const armoredMixed = buildSingleArmor("PRIVATE", mixed, { includeCrc: !p.isV6 });
        let impErr: unknown = null;
        try {
          await pgp.importIdentity(armoredMixed, p.pass);
        } catch (e) {
          impErr = e;
        }
        expect(impErr).toBeInstanceOf(Error);
        expect(pgp.isPassphraseMismatchError(impErr)).toBe(false);

        let vfErr: unknown = null;
        try {
          await pgp.verifyPassphraseLocal(armoredMixed, p.pass);
        } catch (e) {
          vfErr = e;
        }
        expect(vfErr).toBeInstanceOf(Error);
        expect(pgp.isPassphraseMismatchError(vfErr)).toBe(false);

        await expect(pgp.decryptPrivateKeyLocal(armoredMixed, p.pass)).rejects.toThrow();
        await expect(pgp.changePassphrase(armoredMixed, p.pass, "NewPass#99")).rejects.toThrow();
        await expect(pgp.signDetachedWithPrivateKeyB64(sampleData, armoredMixed, p.pass)).rejects.toThrow();
        await expect(pgp.encryptAndSignWithKey("hi", p.pub, armoredMixed, p.pass)).rejects.toThrow();
      }

      // 2) Single-block armored public || private, public || own_public, public || unrelated_public, public || tag0
      const mixedPubBinaries = [
        concatBytes(pubBytes, privBytes),
        concatBytes(pubBytes, pubBytes),
        concatBytes(pubBytes, pubBins[other]),
        concatBytes(pubBytes, new Uint8Array([0xc0, 0x00])),
        concatBytes(pubBytes, new Uint8Array([0x80, 0x00])),
      ];
      for (const mixed of mixedPubBinaries) {
        const armoredMixedPub = buildSingleArmor("PUBLIC", mixed, { includeCrc: !p.isV6 });
        await expect(pgp.inspectPublicKey(armoredMixedPub)).rejects.toThrow();
        await expect(pgp.encryptFor("hello", armoredMixedPub)).rejects.toThrow();
        await expect(pgp.encryptForMany("hello", [armoredMixedPub])).rejects.toThrow();
        await expect(pgp.encryptAndSignWithKey("hello", armoredMixedPub, profiles[0].priv, profiles[0].pass)).rejects.toThrow();
        await expect(pgp.decryptFrom(validCiphertext, armoredMixedPub)).rejects.toThrow();
        expect(await pgp.verifyDetachedB64(sampleData, validSigB64, armoredMixedPub)).toBe(false);
      }
    }

    // Valid verifyDetachedB64 control passes
    expect(await pgp.verifyDetachedB64(sampleData, validSigB64, profiles[0].pub)).toBe(true);

    // Structural armor failures: missing blank separator line, trailing line after CRC-24, two blocks
    const missingBlank = profiles[0].pub.replace("\n\n", "\n");
    await expect(pgp.inspectPublicKey(missingBlank)).rejects.toThrow();
    const doubleBlock = `${profiles[0].pub}\n${profiles[1].pub}`;
    await expect(pgp.inspectPublicKey(doubleBlock)).rejects.toThrow();

    pgp.lockIdentity();
  }, 60000);
});
