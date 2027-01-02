// @vitest-environment jsdom
import { afterEach, expect, it, vi } from "vitest";
import * as openpgp from "openpgp";
import { invoke } from "@tauri-apps/api/core";
import rust from "../../src-tauri/src/lib.rs?raw";
import fixture from "../../src-tauri/fixtures/ipc_wire_contract.json";
import { createMockTauriDb } from "./mockTauriDb";
import { tauri } from "../lib/db";
import { beginActiveWriteSession, endActiveWriteSession } from "../lib/sessionFence";
import * as pgp from "../lib/pgp";
import * as pq from "../lib/pqSession";
import * as protection from "../lib/wipeProtection";
import type { SealV2 } from "../lib/seal";
import { getPlatformInfo } from "../lib/updater";
import type { Message, PersistedFileTransfer, ReplacementContactInput } from "../lib/types";

vi.mock("@tauri-apps/api/core", () => ({ invoke: vi.fn() }));

// Read the real handler list (including the four runtime-specific extras) and signatures.
// Fail on unsupported syntax rather than silently dropping a command.
const handler = rust.slice(rust.indexOf("macro_rules! pigeon_invoke_handler"), rust.indexOf(".run(tauri::generate_context"));
const registered = [...handler.matchAll(/^ +([a-z0-9_]+),$/gm)].map((m) => m[1]).sort();
const types: Record<string, unknown> = fixture.types;
const overrides: Record<string, unknown> = fixture.commands;
const cleanType = (type: string) => type.replace(/(?:\w+::)+/g, "").trim();

function signature(cmd: string) {
  const match = rust.match(new RegExp(`fn ${cmd}(?:<[^>]+>)?\\(([^)]*)\\)\\s*->\\s*([^{]+)`));
  if (!match) throw new Error(cmd);
  const args = new Map<string, string>();
  for (const [, key, type] of match[1].matchAll(/(\w+):\s*([^,]+)/g)) {
    if (!type.startsWith("tauri::")) args.set(key.replace(/_(\w)/g, (_, c) => c.toUpperCase()), cleanType(type));
  }
  const result = cleanType(match[2]).replace(/^Result<(.+), String>$/, "$1");
  return { args, result };
}

function sample(type: string): unknown {
  if (type.startsWith("Vec<")) return [sample(type.slice(4, -1))];
  if (type.startsWith("Option<")) return sample(type.slice(7, -1));
  if (type === "u32" || type === "i64") return 1;
  if (!(type in types)) throw new Error("Missing Rust fixture for " + type);
  return types[type];
}

function compareShape(actual: unknown, expected: unknown, path: string) {
  if (Array.isArray(expected)) {
    expect(Array.isArray(actual), path).toBe(true);
    if (expected.length) for (const item of actual as unknown[]) compareShape(item, expected[0], path + "[]");
  } else if (expected && typeof expected === "object") {
    expect(Object.keys(actual as object).sort(), path).toEqual(Object.keys(expected).sort());
    for (const [key, value] of Object.entries(expected)) {
      compareShape((actual as Record<string, unknown>)[key], value, path + "." + key);
    }
  } else {
    expect(actual === null ? null : typeof actual, path).toBe(expected === null ? null : typeof expected);
  }
}

function checkArgs(cmd: string, raw: Record<string, unknown>) {
  const { args, result } = signature(cmd);
  const wire = JSON.parse(JSON.stringify(raw)) as Record<string, unknown>;
  for (const key of Object.keys(wire)) expect(args.has(key), cmd + "." + key).toBe(true);
  for (const [key, type] of args) {
    const value = wire[key];
    if (type.startsWith("Option<") && value == null) continue;
    if (/^(?:Option<)?[iu](32|64)>?$/.test(type)) {
      expect(Number.isSafeInteger(value), cmd + "." + key).toBe(true);
      if (type.includes("u")) expect(Number(value)).toBeGreaterThanOrEqual(0);
      if (type.includes("32")) expect(Number(value)).toBeLessThan(2 ** 32);
    }
    compareShape(value, sample(type), cmd + "." + key);
  }
  const expected = sample(result);
  if (cmd in overrides) compareShape(overrides[cmd], expected, cmd);
  return overrides[cmd] ?? expected;
}

afterEach(() => {
  vi.unstubAllGlobals();
  vi.resetAllMocks();
});

it("accepts Rust xPk through native unlock and rejects unknown or missing stage_unprotect.meta fields", async () => {
  vi.stubGlobal("__TAURI_INTERNALS__", { invoke });
  const t = fixture.types;
  const stage = t["PqUnlockOutcome<PqStageResult>"];
  vi.mocked(invoke).mockImplementation(async (cmd, args) => checkArgs(cmd, (args ?? {}) as Record<string, unknown>));
  await pgp.initNativeSession(true);
  const created = await pq.createProtectedKeyring("sample-pass");
  const { xPk, ...incomplete } = stage.value.meta;
  expect(created.meta.xPk).toBe(xPk);
  for (const meta of [incomplete, { ...stage.value.meta, extra: 1 }]) {
    vi.mocked(invoke).mockResolvedValueOnce({ ...stage, value: { ...stage.value, meta } });
    await expect(pq.stageUnprotectPqKeyring(created.pqKeysRef, "sample-pass")).rejects.toThrow("stage_unprotect.meta");
    expect(pq.isPqUnlocked()).toBe(false);
  }
  const handle = await pq.stageUnprotectPqKeyring(created.pqKeysRef, "sample-pass");
  expect(await pq.commitUnlockedPqKeyring(handle)).toEqual(created.meta);
  expect((await pq.stageRotateKem("sample-pass")).meta.gen).toBe(2);
  const seal = t.SealV2 as SealV2;
  const opened = await pq.openSealV2WithActive(seal, seal.from, created.meta, {
    expectedFrom: seal.from, expectedRoomId: "room", expectedMsgId: "m", currentSenderBundleGen: 1,
  });
  expect(opened).toEqual(t.SealOpenWireResult);
  const frame = await pq.decryptLocalAttachmentChunkWithSession(null, "a".repeat(32), 0, new Uint8Array([1]));
  expect(frame).toMatchObject({ format: "pga2", totalChunks: 1, isFinal: true });
});

it.each(["Rust serde", "mockTauriDb"])("%s → real native unlock, rotation, seal, attachment and all registered commands", async (source) => {
  const mock = createMockTauriDb();
  const seen = new Set<string>();
  vi.stubGlobal("__TAURI_INTERNALS__", { invoke });
  vi.mocked(invoke).mockImplementation(async (cmd, args) => {
    const raw = (args ?? {}) as Record<string, unknown>;
    const expected = checkArgs(cmd, raw);
    seen.add(cmd);
    if (source === "Rust serde") return expected;
    const actual = await mock.invoke(cmd, raw);
    // Option<String> is null for unsigned messages/encrypted outer packets, and for brand-new profiles with no identity yet.
    if (cmd === "profile_create") {
      expect((actual as Record<string, unknown>).fingerprintPrefix).toBeNull();
      compareShape({ ...(actual as Record<string, unknown>), fingerprintPrefix: "" }, expected, cmd);
    } else if (
      !(cmd === "core_pgp_peek_signer_key_id" && actual === null) &&
      !(cmd === "core_pq_stage_prune_retiring_kem" && actual === null)
    ) {
      compareShape(actual, expected, cmd);
    }
    return actual;
  });
  const passphrase = "sample-pass";
  const data = new Uint8Array([1]);
  const t = fixture.types;
  const storage = "a".repeat(32);
  const { privateKey: binary, publicKey: pub } = await openpgp.generateKey({
    type: "curve25519", userIDs: [{ name: "Alice" }], passphrase, format: "binary",
  });
  await pgp.initNativeSession(true);
  expect(await getPlatformInfo()).toMatchObject(t.PlatformInfo);
  const key = await pgp.generateIdentity({ name: "Alice", email: "a@example.org", passphrase });
  const { fingerprint, publicKey, privateKey } = key;
  await pgp.inspectPublicKey(publicKey);
  await pgp.binaryPublicKeyToArmored(pub);
  const pending = await pgp.binaryPrivateKeyToArmored(binary);
  await pgp.importIdentity(pending, passphrase);
  await pgp.discardPendingPrivateKey(pending);
  await pgp.verifyPassphraseLocal(privateKey, passphrase);
  await pgp.changePassphrase(privateKey, passphrase, passphrase);
  await pgp.encryptAndSignWithKey("hello", publicKey, privateKey, passphrase);
  await pgp.signDetachedWithPrivateKeyB64(data, privateKey, passphrase);
  const created = await pq.createProtectedKeyring(passphrase);
  expect(created.meta.xPk).toHaveLength(44);
  const identity = { ...t.Identity, ...key, pqKeys: created.pqKeysRef };
  const saved = await tauri.identityCreateIfEmpty(identity);
  await tauri.identityGateStatus();
  const stored = (await tauri.identityGet())!;
  await tauri.identityUpdateGuarded(stored, saved.workspaceEpoch);
  await tauri.identitySave(stored);

  const staged = await pgp.decryptPrivateKeyLocal(stored.privateKey, passphrase);
  await pgp.encryptAndSignWithKey("hello", publicKey, staged);
  await pgp.signDetachedB64WithKey(data, staged);
  await pgp.commitUnlockedPrivateKey(staged);
  await pgp.exportProtectedPrivateKey(stored.privateKey, passphrase, passphrase);
  await pgp.exportIdentityPrivateKeyToPath("/tmp/fixture.asc");
  const message = await pgp.encryptFor("hello", publicKey);
  await pgp.encryptForMany("hello", [publicKey]);
  await pgp.peekSignerKeyId(message);
  expect((await pgp.decryptFrom(message, publicKey)).signatureOk).toBe(true);
  await pgp.verifyDetachedB64(data, await pgp.signDetachedB64(data), publicKey);
  await pgp.safetyNumber(fingerprint, fingerprint);

  const pqRef = stored.pqKeys!;
  await pq.verifyPqPassphraseLocal(pqRef, passphrase);
  await pq.reprotectPqKeyring(pqRef, passphrase, passphrase);
  const handle = await pq.stageUnprotectPqKeyring(pqRef, passphrase);
  expect(handle.meta).toEqual(created.meta);
  const bundle = await pq.buildBundleWithSession(handle, { pgpPublic: publicKey, pgpFpr: fingerprint, pgpSig: "AQ==", gen: 1 });
  expect(await pq.commitUnlockedPqKeyring(handle)).toEqual(created.meta);
  expect(pq.getActivePqMeta()).toEqual(created.meta);
  await pq.signCertWithActive({ ...t.SignCertRequest, role: "member" });
  await pq.signRevocationWithActive(fingerprint, fingerprint, "test");
  const ctx = { roomId: "room", msgId: "m", recipients: [fingerprint] };
  const sealed = await pq.sealV2WithActive("hello", fingerprint, [{ fpr: fingerprint, bundle }], { ctx });
  const opened = await pq.openSealV2WithActive(sealed, fingerprint, bundle, {
    expectedFrom: fingerprint, expectedRoomId: "room", expectedMsgId: "m", currentSenderBundleGen: 1, requireRecipients: true,
  });
  expect(opened).toMatchObject({ text: "hello", sigOk: true, contextOk: true });
  const encrypted = await pq.encryptLocalStringWithSession(null, "hello");
  await pq.decryptLocalStringWithSession(null, encrypted);
  const batch = await pq.encryptLocalStringsBatchWithSession(null, [{ plain: "hello", aadScope: "text" }]);
  await pq.decryptLocalStringsBatchWithSession(null, [{ stored: batch[0], aadScope: "text" }]);
  const frame = await pq.encryptLocalAttachmentChunkWithSession(null, storage, 0, data, 1);
  expect((await pq.decryptLocalAttachmentChunkWithSession(null, storage, 0, frame, { expectedTotalChunks: 1 })).plain).toEqual(data);
  const rotation = await pq.stageRotateKem(passphrase);
  expect(rotation.meta.gen).toBe(2);
  await pq.discardLocalPqHandle(rotation.stagedHandle);
  await pq.discardPendingPqKey(rotation.pqKeysRef);
  const pruned = await pq.stagePruneRetiringKem(passphrase, Date.now() + 30 * 86_400_000);
  if (pruned) {
    await pq.discardLocalPqHandle(pruned.stagedHandle);
    await pq.discardPendingPqKey(pruned.pqKeysRef);
  }
  await pq.exportProtectedKeyring(passphrase);
  await pgp.discardLocalPrivateKey(await pgp.decryptPrivateKeyLocal(stored.privateKey, passphrase));

  // Lost replies must send the real cancel/revoke requests with the correct parameter names.
  vi.mocked(invoke).mockResolvedValueOnce(null);
  await expect(pgp.decryptPrivateKeyLocal(stored.privateKey, passphrase)).rejects.toThrow();
  vi.mocked(invoke).mockResolvedValueOnce(null);
  await expect(pq.stageUnprotectPqKeyring(pqRef, passphrase)).rejects.toThrow();
  const retryPgp = await pgp.decryptPrivateKeyLocal(stored.privateKey, passphrase);
  vi.mocked(invoke).mockRejectedValueOnce(new Error("lost reply"));
  await expect(pgp.commitUnlockedPrivateKey(retryPgp)).rejects.toThrow("lost reply");
  const retryPq = await pq.stageUnprotectPqKeyring(pqRef, passphrase);
  vi.mocked(invoke).mockRejectedValueOnce(new Error("lost reply"));
  await expect(pq.commitUnlockedPqKeyring(retryPq)).rejects.toThrow("lost reply");
  // Registered for native cleanup, with no production TS caller.
  await invoke("core_pgp_discard_staged_for_gen", pgp.getNativeSessionBinding()!);
  const wipe = await protection.createWipeVerifier(passphrase, 10000);
  const primary = await protection.createPrimaryPassphraseVerifier(passphrase, 10000);
  expect(await protection.verifyWipePassphrase(passphrase, wipe)).toBe(true);
  expect(await protection.verifyPrimaryPassphrase(passphrase, primary)).toBe(true);
  if (source === "Rust serde") {
    vi.mocked(invoke).mockResolvedValueOnce(fixture.errors.pgp);
    await expect(pgp.verifyPassphraseLocal(stored.privateKey, passphrase)).rejects.toThrow("incorrect");
    vi.mocked(invoke).mockResolvedValueOnce(fixture.errors.pq);
    await expect(pq.verifyPqPassphraseLocal(pqRef, passphrase)).rejects.toThrow("invalid");
    vi.mocked(invoke).mockResolvedValueOnce(fixture.errors.verifier);
    expect(await protection.verifyWipePassphraseDetailed(passphrase, wipe)).toEqual(fixture.errors.verifier);
  }
  await pgp.lockIdentityAsync();
  if (source === "mockTauriDb") compareShape(mock.db.pqSessionStatus(), t.PqSessionStatus, "pqSessionStatus");

  const contact = await tauri.contactAdd(t.Contact, undefined, undefined, t.SettingEntry);
  await tauri.contactUpdate(contact, undefined, undefined, t.SettingEntry);
  await tauri.contactsList();
  await tauri.groupUpsert(t.Group);
  await tauri.groupsList();
  const row = await tauri.messageAdd(t.Message as Message);
  await tauri.messageAddIfAbsent({ ...(t.Message as Message), msgId: "m2" });
  const curEpoch = (await tauri.identityGateStatus()).workspaceEpoch;
  const replaceable = await tauri.messageAdd({
    ...(t.Message as Message),
    direction: "out",
    msgId: "m-replace-old",
    status: "failed",
    channel: "room",
    endpointId: "ep-1",
  });
  const contractWriteTok = beginActiveWriteSession();
  try {
    await tauri.messageReplace({
      oldId: replaceable.id,
      expectedMsgId: replaceable.msgId,
      expectedSenderFpr: replaceable.senderFpr,
      allowedStatuses: ["failed", "local"],
      replacement: {
        ...(t.Message as Message),
        direction: "out",
        msgId: "m-replace-new",
        status: "sending",
        channel: "room",
        endpointId: "ep-1",
      },
      expectedEpoch: curEpoch,
      expectedSessionToken: contractWriteTok,
      requireOwnerExists: true,
    });
    await tauri.messagesList(contact.id);
    await tauri.messagesListPage(contact.id, { limit: 10, expectedEpoch: curEpoch });
    await tauri.messagesListPage(null, { limit: 10, expectedEpoch: curEpoch });
    await tauri.messagesListByGroup("g");
    await tauri.messagesListByGroupPage("g", { limit: 10, expectedEpoch: curEpoch });
    await tauri.messageSetStatus(row.id, "sent", curEpoch);
    await tauri.messageUpdateBody(row.id, "updated");
    await tauri.messageExists(row.msgId, fingerprint, "g");
    await tauri.messageDelete(row.id, curEpoch);
    const condDelRow = await tauri.messageAdd({
      ...(t.Message as Message),
      direction: "out",
      msgId: "m-cond-del-1",
      status: "failed",
      channel: "room",
      endpointId: "ep-1",
    });
    await tauri.messageDeleteConditional({
      id: condDelRow.id,
      expectedMsgId: condDelRow.msgId,
      expectedSenderFpr: condDelRow.senderFpr!,
      allowedStatuses: ["failed", "partial"],
      expectedContactId: condDelRow.contactId,
      expectedGroupId: condDelRow.groupId,
      expectedChannel: condDelRow.channel ?? null,
      expectedEndpointId: condDelRow.endpointId ?? null,
      expectedEpoch: curEpoch,
      expectedSessionToken: contractWriteTok,
    });
  } finally {
    endActiveWriteSession(contractWriteTok);
  }
  const contactForGuardedDelete = await tauri.contactAdd({ ...t.Contact, fingerprint: "b".repeat(40) });
  await tauri.contactDeleteGuarded(contactForGuardedDelete.id, {
    maxMessageCreatedAt: 100,
    clockEntry: t.SettingEntry,
    tombstoneEntry: t.SettingEntry,
  });
  await tauri.contactDelete(contact.id);
  await tauri.groupDelete("g", curEpoch, undefined, t.SettingEntry);
  await tauri.partialUpsert(t.PartialMessage, curEpoch);
  await tauri.partialList();
  await tauri.partialDelete("m", curEpoch);
  await tauri.fileTransferUpsert(t.PersistedFileTransfer as PersistedFileTransfer);
  await tauri.fileTransferList();
  await tauri.fileTransferDelete("s");
  await tauri.failedUnlockIncrement(3);
  const reset = await tauri.failedUnlockReset();
  await tauri.settingsSet("test", "ok");
  await tauri.settingsGet("test");
  await tauri.settingsBatchSetGuarded([t.SettingEntry], reset.workspaceEpoch);
  await tauri.attachmentInfo(storage);
  await tauri.attachmentPutChunk(storage, 0, "AQ==");
  await tauri.attachmentAssemble(storage, 1);
  await tauri.attachmentMarkVerified(storage, { ...t.AttachmentVerifiedMeta, format: "pga2" });
  await tauri.attachmentReadChunk(storage, 0, 1);
  await tauri.attachmentSaveToPath(storage, "/tmp/fixture");
  await tauri.attachmentDelete(storage);
  await tauri.attachmentCleanupUnverified([storage]);
  await tauri.writeTextFile("/tmp/fixture", "text");
  const stream = await tauri.exportStreamOpen("/tmp/fixture");
  await tauri.exportStreamWrite(stream, "AQ==");
  await tauri.exportStreamFinish(stream);
  await tauri.exportStreamAbort(await tauri.exportStreamOpen("/tmp/fixture"));
  await tauri.wipeAll();
  const backup = { ...identity, privateKey: "sample", pqKeys: "sample" };
  await tauri.restoreFullBackupAtomic(backup, [t.SettingEntry]);
  await tauri.secureShredAll();
  await tauri.commitReplacementWorkspaceAtomic(backup, [t.SettingEntry], [t.ReplacementContactInput as ReplacementContactInput]);
  await tauri.profileUpdateMeta("default", { fingerprintPrefix: "aabbccdd11223344" });
  await tauri.profileList();
  const createdProf = await tauri.profileCreate("工作身份");
  await tauri.profileUpdateMeta(createdProf.id, { label: "工作身份2", fingerprintPrefix: "aabbccdd11223344" });
  const curRid = pgp.getNativeSessionBinding()?.rendererId ?? "renderer";
  await tauri.profileSwitch(createdProf.id, curRid);
  await tauri.profileDelete(createdProf.id, curRid);
  await tauri.securityPosture();
  await tauri.sendLocalNotification("密鸽", "收到一条新的加密消息");
  await tauri.updateDownloadAsset({
    downloadId: "dl_1",
    assetUrl: "https://github.com/EventHorizonXT/pigeon/releases/download/v26.12.27/Pigeon_v26.12.27_macos_arm64.dmg",
    expectedSha256: "a".repeat(64),
    expectedSize: 1024,
    preferredRoute: "gh-proxy.com",
  });
  await tauri.updateCancelDownload("dl_1");
  await tauri.updateInstallFile("/tmp/updates/Pigeon_v26.12.27_test.dmg", "a".repeat(64));
  expect([...seen].sort()).toEqual(registered);
}, 30000);
