import { createRequire } from "node:module";
import * as openpgp from "openpgp";
import { ed25519, x25519 } from "@noble/curves/ed25519.js";
import { sha3_256 } from "@noble/hashes/sha3.js";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { beforeAll, beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("cloudflare:workers", () => ({
  DurableObject: class MockDurableObject<Env = unknown> {
    constructor(
      protected readonly ctx: unknown,
      protected readonly env: Env,
    ) {}
  },
}));

import { parseRelayConfig } from "../src/config";
import {
  authPayload,
  bytesToBase64,
  decodeStrictBase64Bounded,
  parseAndValidatePublicKeyActive,
  validateBundle,
} from "../src/auth";
import { migrateRelaySchema, type SqlCursorLike, type SqlStorageLike, type SqlStorageValueLike } from "../src/sqlite-store";
import { PigeonRelayDO, type CloudflareRelayEnv } from "../src/relay-do";

const { DatabaseSync } = createRequire(import.meta.url)("node:sqlite") as {
  DatabaseSync: new (path: string) => {
    exec(sql: string): void;
    prepare(sql: string): {
      all(...params: unknown[]): unknown[];
      iterate(...params: unknown[]): IterableIterator<unknown>;
      run(...params: unknown[]): void;
    };
  };
};

function createSqliteAdapter(): SqlStorageLike {
  const db = new DatabaseSync(":memory:");
  return {
    exec<T extends Record<string, SqlStorageValueLike> = Record<string, SqlStorageValueLike>>(
      query: string,
      ...bindings: unknown[]
    ): SqlCursorLike<T> {
      const trimmed = query.trim();
      const upper = trimmed.toUpperCase();
      if (bindings.length === 0 && (upper.startsWith("CREATE ") || upper.startsWith("ALTER ") || trimmed.includes(";\n"))) {
        db.exec(trimmed);
        return { toArray: () => [], one: () => ({}) as T, *[Symbol.iterator]() {} };
      }
      const stmt = db.prepare(trimmed);
      if (upper.startsWith("SELECT ")) {
        return {
          toArray: () => stmt.all(...(bindings as Array<string | number | null | Uint8Array>)) as T[],
          one: () => {
            const rows = stmt.all(...(bindings as Array<string | number | null | Uint8Array>)) as T[];
            if (rows.length === 0) throw new Error("Expected one row");
            return rows[0];
          },
          *[Symbol.iterator]() {
            for (const row of stmt.iterate(...(bindings as Array<string | number | null | Uint8Array>))) {
              yield row as T;
            }
          },
        };
      }
      stmt.run(...(bindings as Array<string | number | null | Uint8Array>));
      return { toArray: () => [], one: () => ({}) as T, *[Symbol.iterator]() {} };
    },
  };
}

class FakeWebSocket {
  attachment: unknown = null;
  sent: Array<Record<string, unknown>> = [];
  closed = false;
  closeCode: number | null = null;
  closeReason: string | null = null;

  send(data: string) {
    if (this.closed) throw new Error("closed");
    this.sent.push(JSON.parse(data) as Record<string, unknown>);
  }
  close(code?: number, reason?: string) {
    this.closed = true;
    this.closeCode = code ?? 1000;
    this.closeReason = reason ?? "";
  }
  serializeAttachment(value: unknown) {
    this.attachment = structuredClone(value);
  }
  deserializeAttachment() {
    return this.attachment ? structuredClone(this.attachment) : null;
  }
  drain(): Array<Record<string, unknown>> {
    const out = this.sent;
    this.sent = [];
    return out;
  }
}

class FakeWebSocketPair {
  0 = new FakeWebSocket();
  1 = new FakeWebSocket();
}

function createHarness(envOverrides: Partial<CloudflareRelayEnv> = {}) {
  const sql = createSqliteAdapter();
  const sockets = new Set<FakeWebSocket>();
  let alarmAt: number | null = null;

  const ctx = {
    storage: {
      sql,
      async getAlarm() {
        return alarmAt;
      },
      async setAlarm(ts: number) {
        alarmAt = ts;
      },
    },
    blockConcurrencyWhile<T>(cb: () => Promise<T>): Promise<T> {
      return cb();
    },
    acceptWebSocket(ws: FakeWebSocket) {
      sockets.add(ws);
    },
    getWebSockets(): FakeWebSocket[] {
      return [...sockets].filter((s) => !s.closed);
    },
  } as unknown as DurableObjectState;

  const env = {
    RELAY: {} as DurableObjectNamespace<PigeonRelayDO>,
    ...envOverrides,
  } as CloudflareRelayEnv;

  const relay = new PigeonRelayDO(ctx, env);

  async function openSocket(): Promise<{ ws: FakeWebSocket; hello: Record<string, unknown> }> {
    const res = await relay.fetch(
      new Request("https://relay.example.workers.dev/ws", {
        headers: { Upgrade: "websocket" },
      }),
    );
    expect(res.status).toBe(101);
    const serverWs = (res as unknown as { webSocket: FakeWebSocket }).webSocket;
    // Wait: our FakeWebSocketPair puts client at 0, server at 1; relay accepts server
    const accepted = [...sockets][sockets.size - 1];
    expect(accepted).toBeTruthy();
    expect(serverWs).toBeTruthy();
    const hello = accepted.drain()[0];
    expect(hello.type).toBe("hello");
    return { ws: accepted, hello };
  }

  async function send(ws: FakeWebSocket, frame: Record<string, unknown>): Promise<Array<Record<string, unknown>>> {
    await relay.webSocketMessage(ws as unknown as WebSocket, JSON.stringify(frame));
    return ws.drain();
  }

  return {
    sql,
    sockets,
    relay,
    getAlarm: () => alarmAt,
    openSocket,
    send,
  };
}

interface TestUser {
  fpr: string;
  pub: string;
  priv: openpgp.PrivateKey;
}

async function makeUser(name: string, opts?: { expirationTime?: number; v6?: boolean }): Promise<TestUser> {
  const { privateKey, publicKey } = await openpgp.generateKey({
    type: "ecc",
    curve: "curve25519Legacy",
    userIDs: [{ name, email: `${name}@example.com` }],
    keyExpirationTime: opts?.expirationTime ?? 0,
    format: "armored",
    ...(opts?.v6 ? { config: { v6Keys: true } } : {}),
  });
  const priv = await openpgp.readPrivateKey({ armoredKey: privateKey });
  const pub = await openpgp.readKey({ armoredKey: publicKey });
  return { fpr: pub.getFingerprint().toLowerCase(), pub: publicKey, priv };
}

async function signDetachedB64(priv: openpgp.PrivateKey, data: Uint8Array): Promise<string> {
  const msg = await openpgp.createMessage({ binary: data });
  const sig = (await openpgp.sign({
    message: msg,
    signingKeys: priv,
    detached: true,
    format: "binary",
  })) as Uint8Array;
  return bytesToBase64(sig);
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes).map((b) => b.toString(16).padStart(2, "0")).join("");
}

function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  const entries = Object.entries(value as Record<string, unknown>)
    .filter(([, v]) => v !== undefined)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([k, v]) => `${JSON.stringify(k)}:${canonicalJson(v)}`);
  return `{${entries.join(",")}}`;
}

async function makeSignedBundle(
  user: TestUser,
  overrides?: Record<string, unknown>,
  opts?: { gen?: number; omitSigs?: boolean; omitPgpSig?: boolean; createdAt?: number },
): Promise<string> {
  const edSk = crypto.getRandomValues(new Uint8Array(32));
  const edPk = bytesToBase64(ed25519.getPublicKey(edSk));
  const xSk = crypto.getRandomValues(new Uint8Array(32));
  const xPk = bytesToBase64(x25519.getPublicKey(xSk));
  const dsa = ml_dsa65.keygen();
  const mldsaPk = bytesToBase64(dsa.publicKey);
  const kem = ml_kem768.keygen();
  const kemPk = bytesToBase64(kem.publicKey);
  const gen = (overrides?.gen as number | undefined) ?? opts?.gen ?? 1;
  const enc = new TextEncoder();

  const pqFpr = bytesToHex(sha3_256(enc.encode(`${edPk}:${mldsaPk}:${kemPk}:${xPk}:2`)));
  const pqAnchor = bytesToHex(sha3_256(enc.encode(`${edPk}:${mldsaPk}:anchor:2`)));

  const base: Record<string, unknown> = {
    v: 2,
    pgp: user.pub,
    pgpFpr: user.fpr,
    gen,
    edPk,
    mldsaPk,
    kemPk,
    xPk,
    kemPrevPk: null,
    xPrevPk: null,
    pqFpr,
    pqAnchor,
    certs: [],
    revocations: [],
    ...(opts?.createdAt !== undefined ? { createdAt: opts.createdAt } : {}),
    ...overrides,
  };

  if (!opts?.omitPgpSig && overrides?.pgpSig === undefined) {
    const bindingPayload = enc.encode(
      canonicalJson({
        domain: "pigeon-bundle-pgp-binding-v2",
        v: 2,
        pgpFpr: user.fpr,
        edPk: base.edPk,
        mldsaPk: base.mldsaPk,
        kemPk: base.kemPk,
        xPk: base.xPk,
        gen: base.gen,
      }),
    );
    base.pgpSig = await signDetachedB64(user.priv, bindingPayload);
  }

  if (opts?.omitSigs) {
    return JSON.stringify(base);
  }
  const msgBytes = enc.encode(canonicalJson(base));
  const sigs = {
    ed: bytesToBase64(ed25519.sign(msgBytes, edSk)),
    pq: bytesToBase64(ml_dsa65.sign(msgBytes, dsa.secretKey)),
  };
  return JSON.stringify({ ...base, sigs });
}

describe("Cloudflare Workers Relay (PigeonRelayDO)", () => {
  let alice: TestUser;
  let bob: TestUser;
  let charlie: TestUser;
  let revokedAlice: string;
  let expiredBob: TestUser;

  beforeAll(async () => {
    vi.stubGlobal("WebSocketPair", FakeWebSocketPair);
    const baseResponse = globalThis.Response;
    class MockResponse extends baseResponse {
      webSocket?: unknown;
      constructor(body?: BodyInit | null, init?: ResponseInit & { webSocket?: unknown }) {
        if (init?.status === 101) {
          super(null, { status: 200 });
          Object.defineProperty(this, "status", { value: 101 });
          this.webSocket = init.webSocket;
          return;
        }
        super(body, init);
      }
    }
    vi.stubGlobal("Response", MockResponse);

    [alice, bob, charlie] = await Promise.all([makeUser("alice"), makeUser("bob"), makeUser("charlie")]);
    const revoked = await openpgp.revokeKey({
      key: alice.priv,
      reasonForRevocation: { flag: openpgp.enums.reasonForRevocation.keyCompromised, string: "compromised" },
    });
    revokedAlice = revoked.publicKey;

    const expDate = new Date(Date.now() - 3600_000);
    const pastGen = await openpgp.generateKey({
      type: "ecc",
      curve: "curve25519Legacy",
      userIDs: [{ name: "expired", email: "exp@example.com" }],
      date: new Date(Date.now() - 7200_000),
      keyExpirationTime: 60,
      format: "armored",
    });
    const expPriv = await openpgp.readPrivateKey({ armoredKey: pastGen.privateKey });
    const expPub = await openpgp.readKey({ armoredKey: pastGen.publicKey });
    expect(expDate.getTime()).toBeLessThan(Date.now());
    expiredBob = { fpr: expPub.getFingerprint().toLowerCase(), pub: pastGen.publicKey, priv: expPriv };
  }, 60000);

  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it("enforces fail-closed config, ALLOWED_FPRS parsing, and numeric bounds", () => {
    expect(() => parseRelayConfig({})).toThrow(/bad_config|访问控制/);
    expect(() => parseRelayConfig({ ALLOWED_FPRS: " , ; \n " })).toThrow(/空或仅含分隔符/);
    expect(() => parseRelayConfig({ ALLOWED_FPRS: "super-secret-bad-input" })).toThrow(/ALLOWED_FPRS 第 1 条配置无效/);
    try {
      parseRelayConfig({ ALLOWED_FPRS: "super-secret-bad-input" });
    } catch (err) {
      expect(String(err)).not.toContain("super-secret-bad-input");
    }

    const grouped = `${alice.fpr.toUpperCase().match(/.{1,4}/g)!.join(" ")};\n${bob.fpr}`;
    const cfg = parseRelayConfig({
      RELAY_NAME: "测试私人中继",
      ALLOWED_FPRS: grouped,
      QUEUE_TTL_SECS: "5",
      QUEUE_MAX: "99999",
      MAX_QUEUE_BYTES_PER_RECIPIENT: "100",
      MAX_BLOCKS: "5000",
      MAX_BLOCK_BYTES: "10",
      MAX_GROUP_MEMBERS: "999",
    });
    expect(cfg.allowedFprs?.size).toBe(2);
    expect(cfg.allowedFprs?.has(alice.fpr)).toBe(true);
    expect(cfg.queueTtlSecs).toBe(60);
    expect(cfg.queueMax).toBe(5000);
    expect(cfg.maxQueueBytesPerRecipient).toBe(65536);
    expect(cfg.maxBlocks).toBe(2048);
    expect(cfg.maxBlockBytes).toBe(256);
    expect(cfg.maxGroupMembers).toBe(256);

    expect(parseRelayConfig({ ALLOW_PUBLIC_RELAY: "true" }).allowPublicRelay).toBe(true);
  });

  it("returns 500 bad_config when unconfigured and zero-leak /health when configured", async () => {
    const bad = createHarness();
    const badRes = await bad.relay.fetch(new Request("https://relay.example.workers.dev/health"));
    expect(badRes.status).toBe(500);
    const badJson = (await badRes.json()) as { error: { code: string } };
    expect(badJson.error.code).toBe("bad_config");

    const good = createHarness({ RELAY_NAME: "Alice 中继", RELAY_SECRET: "top-secret-123" });
    migrateRelaySchema(good.sql);
    migrateRelaySchema(good.sql); // idempotent check

    const healthRes = await good.relay.fetch(new Request("https://relay.example.workers.dev/health"));
    expect(healthRes.status).toBe(200);
    const body = (await healthRes.json()) as Record<string, unknown>;
    expect(body).toEqual({
      ok: true,
      kind: "pigeon-relay",
      runtime: "cloudflare-workers",
      protocol: 1,
      server_name: "Alice 中继",
      requires_secret: true,
      limits: {
        max_blocks: 512,
        max_block_bytes: 16384,
        max_group_members: 128,
      },
    });
    expect(JSON.stringify(body)).not.toContain(alice.fpr);
    expect(body).not.toHaveProperty("accounts");
    expect(body).not.toHaveProperty("groups");

    const nonWs = await good.relay.fetch(new Request("https://relay.example.workers.dev/ws"));
    expect(nonWs.status).toBe(426);
  });

  it("validates strict base64, single-key framing, revoked/expired keys, and BundleV2", async () => {
    expect(() => decodeStrictBase64Bounded("YQ== ", 16)).toThrow();
    expect(() => decodeStrictBase64Bounded("YQ", 16)).toThrow();
    expect(() => decodeStrictBase64Bounded("YR==", 16)).toThrow();
    expect(Array.from(decodeStrictBase64Bounded("YQ==", 16))).toEqual([97]);

    await expect(parseAndValidatePublicKeyActive(alice.priv.armor())).rejects.toThrow(/私钥/);
    await expect(parseAndValidatePublicKeyActive(`${alice.pub}\n${bob.pub}`)).rejects.toThrow(/单个/);
    await expect(parseAndValidatePublicKeyActive(revokedAlice)).rejects.toThrow(/吊销|校验失败/);
    await expect(parseAndValidatePublicKeyActive(expiredBob.pub)).rejects.toThrow(/过期|校验失败/);

    const goodBundle = await makeSignedBundle(alice);
    const info = await validateBundle(goodBundle, alice.fpr);
    expect(info.generation).toBe(1);
    expect(info.hash).toMatch(/^[0-9a-f]{64}$/);
    await expect(validateBundle(goodBundle, bob.fpr)).rejects.toThrow(/不匹配/);
    const tamperedBundle = await makeSignedBundle(alice, { edPk: "dGFtcGVyZWQ=", pgpSig: JSON.parse(goodBundle).pgpSig });
    await expect(validateBundle(tamperedBundle, alice.fpr)).rejects.toThrow();
    await expect(validateBundle(JSON.stringify({ v: 1, pgp: alice.pub }), alice.fpr)).rejects.toThrow(/版本/);
    // P1-03: incomplete two-field bundle, stripped self-sigs, out-of-range gen, non-finite createdAt
    await expect(validateBundle(JSON.stringify({ v: 2, pgp: alice.pub }), alice.fpr)).rejects.toThrow(/edPk/);
    const strippedSigs = await makeSignedBundle(alice, undefined, { omitSigs: true });
    await expect(validateBundle(strippedSigs, alice.fpr)).rejects.toThrow(/sigs/);
    const genZero = await makeSignedBundle(alice, undefined, { gen: 0 });
    await expect(validateBundle(genZero, alice.fpr)).rejects.toThrow(/gen/);
    const genOverflow = await makeSignedBundle(alice, undefined, { gen: 4294967296 });
    await expect(validateBundle(genOverflow, alice.fpr)).rejects.toThrow(/gen/);
    const genFloat = await makeSignedBundle(alice, undefined, { gen: 1.5 });
    await expect(validateBundle(genFloat, alice.fpr)).rejects.toThrow(/gen/);
    const parsedGood = JSON.parse(goodBundle) as Record<string, unknown>;
    await expect(validateBundle(JSON.stringify({ ...parsedGood, createdAt: "bad" }), alice.fpr)).rejects.toThrow(/createdAt/);
  });

  it("completes hello -> resume(bad_token) -> auth(unknown_account) -> register(secret) without consuming nonce", async () => {
    const h = createHarness({ RELAY_SECRET: "join-secret-99" });
    const { ws, hello } = await h.openSocket();
    expect(hello.requires_secret).toBe(true);

    // 1. resume with stale token -> bad_token with fresh nonce
    const r1 = await h.send(ws, { type: "resume", token: "stale-token" });
    expect(r1[0].type).toBe("error");
    expect(r1[0].code).toBe("bad_token");
    const refreshedNonce = String(r1[0].nonce);
    expect(refreshedNonce.length).toBeGreaterThanOrEqual(16);

    // 2. unauthenticated key_lookup rejected
    const rLookup = await h.send(ws, { type: "key_lookup", fingerprint: alice.fpr });
    expect(rLookup[0]).toMatchObject({ type: "error", code: "not_authed" });

    // 3. auth unknown_account MUST NOT consume refreshedNonce
    const authSig = await signDetachedB64(alice.priv, authPayload("pigeon-auth", alice.fpr, refreshedNonce));
    const r2 = await h.send(ws, { type: "auth", fingerprint: alice.fpr, sig_b64: authSig });
    expect(r2[0]).toMatchObject({ type: "error", code: "unknown_account" });

    // 4. register with wrong secret -> bad_secret
    const regSig = await signDetachedB64(alice.priv, authPayload("pigeon-register", alice.fpr, refreshedNonce));
    const bundle = await makeSignedBundle(alice);
    const rWrong = await h.send(ws, {
      type: "register",
      fingerprint: alice.fpr,
      public_key: alice.pub,
      bundle,
      sig_b64: regSig,
      secret: "wrong",
    });
    expect(rWrong[0]).toMatchObject({ type: "error", code: "bad_secret" });

    // 5. register with right secret using the EXACT same refreshedNonce
    const rOk = await h.send(ws, {
      type: "register",
      fingerprint: alice.fpr,
      public_key: alice.pub,
      bundle,
      sig_b64: regSig,
      secret: "join-secret-99",
    });
    expect(rOk[0].type).toBe("register_ok");
    const aliceToken = String(rOk[0].token);
    expect(aliceToken.length).toBe(64);

    // 6. authenticated key_lookup returns public_key + bundle (trimmed armor)
    const rKey = await h.send(ws, { type: "key_lookup", fingerprint: alice.fpr });
    expect(rKey[0]).toMatchObject({ type: "key", fingerprint: alice.fpr, public_key: alice.pub.trim(), bundle });
    const rMiss = await h.send(ws, { type: "key_lookup", fingerprint: "0".repeat(40) });
    expect(rMiss[0]).toMatchObject({ type: "key", fingerprint: "0".repeat(40), public_key: null, bundle: null });

    // 7. ping -> pong
    expect((await h.send(ws, { type: "ping" }))[0]).toEqual({ type: "pong" });

    // 8. resume works with valid token
    const ws2 = await h.openSocket();
    const rResume = await h.send(ws2.ws, { type: "resume", token: aliceToken });
    expect(rResume[0]).toMatchObject({ type: "auth_ok", token: aliceToken, queued: 0 });
  });

  it("enforces ALLOWED_FPRS on auth/register and invalidates revoked keys on resume (F-02)", async () => {
    const h1 = createHarness({ ALLOWED_FPRS: alice.fpr });
    const aConn = await h1.openSocket();
    const aSig = await signDetachedB64(alice.priv, authPayload("pigeon-register", alice.fpr, String(aConn.hello.nonce)));
    const aReg = await h1.send(aConn.ws, {
      type: "register",
      fingerprint: alice.fpr,
      public_key: alice.pub,
      sig_b64: aSig,
    });
    expect(aReg[0].type).toBe("register_ok");
    const aToken = String(aReg[0].token);

    // Charlie is blocked by ALLOWED_FPRS
    const cConn = await h1.openSocket();
    const cSig = await signDetachedB64(charlie.priv, authPayload("pigeon-register", charlie.fpr, String(cConn.hello.nonce)));
    const cReg = await h1.send(cConn.ws, {
      type: "register",
      fingerprint: charlie.fpr,
      public_key: charlie.pub,
      sig_b64: cSig,
    });
    expect(cReg[0]).toMatchObject({ type: "error", code: "not_allowed" });

    // Simulate Alice's stored key becoming revoked -> resume MUST reject bad_token and delete sessions
    h1.sql.exec("UPDATE accounts SET public_key = ? WHERE fingerprint = ?", revokedAlice, alice.fpr);
    const aResumeConn = await h1.openSocket();
    const aResume = await h1.send(aResumeConn.ws, { type: "resume", token: aToken });
    expect(aResume[0]).toMatchObject({ type: "error", code: "bad_token" });
    expect(aResume[0].nonce).toBeTruthy();
    const remainingSessions = h1.sql
      .exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM sessions WHERE fingerprint = ?", alice.fpr)
      .one();
    expect(Number(remainingSessions.cnt)).toBe(0);

    // Live disconnect when ALLOWED_FPRS no longer includes an already-connected socket
    const hLive = createHarness({ ALLOWED_FPRS: `${alice.fpr},${bob.fpr}` });
    const bobConn = await hLive.openSocket();
    const bobSig = await signDetachedB64(bob.priv, authPayload("pigeon-register", bob.fpr, String(bobConn.hello.nonce)));
    expect((await hLive.send(bobConn.ws, { type: "register", fingerprint: bob.fpr, public_key: bob.pub, sig_b64: bobSig }))[0].type).toBe("register_ok");
    const restrictedCtx = {
      storage: { sql: hLive.sql, async getAlarm() { return null; }, async setAlarm() {} },
      blockConcurrencyWhile<T>(cb: () => Promise<T>): Promise<T> { return cb(); },
      acceptWebSocket() {},
      getWebSockets: () => [...hLive.sockets].filter((s) => !s.closed),
    } as unknown as DurableObjectState;
    new PigeonRelayDO(restrictedCtx, { RELAY: {} as DurableObjectNamespace<PigeonRelayDO>, ALLOWED_FPRS: alice.fpr });
    expect(bobConn.ws.closed).toBe(true);
    expect(bobConn.ws.closeCode).toBe(4001);
    expect(bobConn.ws.drain()[0]).toMatchObject({ type: "error", code: "not_allowed" });
  });

  it("supports DM, multi-group lifecycle, presence, persist-before-route, bounded inFlight window, and alarm cleanup", async () => {
    const h = createHarness({ RELAY_SECRET: "s", QUEUE_MAX: "80", MAX_GROUP_MEMBERS: "3" });

    const registerUser = async (u: TestUser) => {
      const { ws, hello } = await h.openSocket();
      const sig = await signDetachedB64(u.priv, authPayload("pigeon-register", u.fpr, String(hello.nonce)));
      const res = await h.send(ws, { type: "register", fingerprint: u.fpr, public_key: u.pub, sig_b64: sig, secret: "s" });
      expect(res[0].type).toBe("register_ok");
      return { ws, token: String(res[0].token) };
    };

    const a = await registerUser(alice);
    const b = await registerUser(bob);
    const c = await registerUser(charlie);

    // Presence
    const pres = await h.send(a.ws, { type: "presence", fprs: [bob.fpr, charlie.fpr, "0".repeat(40)] });
    expect(pres[0]).toMatchObject({ type: "presence", online: [bob.fpr, charlie.fpr] });

    // Multi-group creation + messaging
    const aCreate1 = await h.send(a.ws, { type: "group_create", name: "群一", members: [bob.fpr] });
    const aGroup1 = aCreate1[0];
    const bGroup1 = b.ws.drain()[0];
    expect(aGroup1.type).toBe("group_state");
    expect(bGroup1.type).toBe("group_state");
    const g1 = String(aGroup1.group_id);

    const aCreate2 = await h.send(a.ws, { type: "group_create", name: "群二", members: [bob.fpr, charlie.fpr] });
    const g2 = String(aCreate2[0].group_id);
    b.ws.drain();
    c.ws.drain();
    expect(g1).not.toBe(g2);

    // Group add & leave (including empty group cleanup)
    const aAdd = await h.send(a.ws, { type: "group_add", group_id: g1, fpr: charlie.fpr });
    expect(aAdd[0]).toMatchObject({ type: "group_state", group_id: g1, members: [alice.fpr, bob.fpr, charlie.fpr].sort() });
    const addFrames = c.ws.drain();
    expect(addFrames[0]).toMatchObject({ type: "group_state", group_id: g1, members: [alice.fpr, bob.fpr, charlie.fpr].sort() });
    b.ws.drain();

    // MAX_GROUP_MEMBERS enforcement (g1 already has 3/3)
    const fourth = await makeUser("dave");
    const dReg = await registerUser(fourth);
    const overLimit = await h.send(a.ws, { type: "group_add", group_id: g1, fpr: fourth.fpr });
    expect(overLimit[0]).toMatchObject({ type: "error", code: "too_many_members" });
    dReg.ws.close();
    h.sockets.delete(dReg.ws);

    const aLeave = await h.send(a.ws, { type: "group_leave", group_id: g1 });
    expect(aLeave[0]).toMatchObject({ type: "group_state", group_id: g1 });
    b.ws.drain();
    c.ws.drain();
    await h.send(b.ws, { type: "group_leave", group_id: g1 });
    await h.send(c.ws, { type: "group_leave", group_id: g1 });
    const leftGroupRow = h.sql.exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM groups WHERE id = ?", g1).one();
    expect(Number(leftGroupRow.cnt)).toBe(0);
    b.ws.drain();
    c.ws.drain();

    // Persist-before-route + bounded inFlight window (64) + explicit ACK pagination
    b.ws.close();
    h.sockets.delete(b.ws);

    let fakeNow = Date.now();
    const nowSpy = vi.spyOn(Date, "now").mockImplementation(() => fakeNow);
    for (let i = 0; i < 70; i++) {
      if (i > 0 && i % 20 === 0) fakeNow += 1100;
      const ack = await h.send(a.ws, { type: "send", to: bob.fpr, msg_id: `M_${i}`, blocks: [`BLK_${i}`] });
      expect(ack[0]).toMatchObject({ type: "sent_ack", msg_id: `M_${i}`, to: bob.fpr, queued: true });
    }
    nowSpy.mockRestore();
    // Deduplication: re-sending M_0 stays idempotent
    const dupAck = await h.send(a.ws, { type: "send", to: bob.fpr, msg_id: "M_0", blocks: ["BLK_0"] });
    expect(dupAck[0]).toMatchObject({ type: "sent_ack", msg_id: "M_0", queued: true });
    const totalQueued = h.sql.exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM queue WHERE to_fpr = ?", bob.fpr).one();
    expect(Number(totalQueued.cnt)).toBe(70);

    // Bob reconnects: receives auth_ok(queued: 70), group_state(g2), and ONLY 64 messages in first bounded window
    const b2 = await h.openSocket();
    const bResumeFrames = await h.send(b2.ws, { type: "resume", token: b.token });
    expect(bResumeFrames[0]).toMatchObject({ type: "auth_ok", queued: 70 });
    expect(bResumeFrames[1]).toMatchObject({ type: "group_state", group_id: g2 });
    const page1 = bResumeFrames.filter((f) => f.type === "message");
    expect(page1).toHaveLength(64);
    const page1Ids = page1.map((f) => Number(f.queue_id));

    // Alice CANNOT ack Bob's queue IDs
    const spoofAck = await h.send(a.ws, { type: "ack", ids: [page1Ids[0]] });
    expect(spoofAck[0]).toMatchObject({ type: "ack_ok", deleted: 0 });

    // Bob acks first 64 -> remaining 6 arrive immediately
    const bobAck = await h.send(b2.ws, { type: "ack", ids: page1Ids });
    expect(bobAck[0]).toMatchObject({ type: "ack_ok", deleted: 64 });
    const page2 = bobAck.filter((f) => f.type === "message");
    expect(page2).toHaveLength(6);

    // Bob acks last 6 -> queue empty
    const bobAck2 = await h.send(b2.ws, { type: "ack", ids: page2.map((f) => Number(f.queue_id)) });
    expect(bobAck2[0]).toMatchObject({ type: "ack_ok", deleted: 6 });
    const remaining = h.sql.exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM queue WHERE to_fpr = ?", bob.fpr).one();
    expect(Number(remaining.cnt)).toBe(0);

    // Alarm cleans up expired records
    h.sql.exec(
      "INSERT INTO queue (to_fpr, from_fpr, group_id, msg_id, blocks, byte_size, created_at, expires_at) VALUES (?, ?, NULL, 'OLD', '[\"x\"]', 5, 1, 1)",
      bob.fpr,
      alice.fpr,
    );
    h.sql.exec("INSERT INTO nonces (nonce, expires_at) VALUES ('expired-nonce', 1)");
    await h.relay.alarm();
    expect(Number(h.sql.exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM queue WHERE msg_id = 'OLD'").one().cnt)).toBe(0);
    expect(Number(h.sql.exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM nonces WHERE nonce = 'expired-nonce'").one().cnt)).toBe(0);
  });

  it("enforces queue_full on count & byte quota and rejects corrupt CRC-24 / v6 keys work", async () => {
    // Corrupt CRC-24 check
    const lines = alice.pub.trim().split("\n");
    const crcIdx = lines.findIndex((l) => l.startsWith("="));
    expect(crcIdx).toBeGreaterThan(0);
    const badCrcChar = lines[crcIdx][1] === "A" ? "B" : "A";
    lines[crcIdx] = "=" + badCrcChar + lines[crcIdx].slice(2);
    await expect(parseAndValidatePublicKeyActive(lines.join("\n"))).rejects.toThrow(/CRC-24/);

    // Byte quota check
    const h = createHarness({
      RELAY_SECRET: "s",
      QUEUE_MAX: "100",
      MAX_QUEUE_BYTES_PER_RECIPIENT: "65536",
      MAX_BLOCK_BYTES: "40000",
    });
    const reg = async (u: TestUser) => {
      const { ws, hello } = await h.openSocket();
      const sig = await signDetachedB64(u.priv, authPayload("pigeon-register", u.fpr, String(hello.nonce)));
      expect((await h.send(ws, { type: "register", fingerprint: u.fpr, public_key: u.pub, sig_b64: sig, secret: "s" }))[0].type).toBe("register_ok");
      return ws;
    };
    const aWs = await reg(alice);
    const bWs = await reg(bob);
    bWs.close();
    h.sockets.delete(bWs);

    const big1 = await h.send(aWs, { type: "send", to: bob.fpr, msg_id: "BIG1", blocks: ["A".repeat(35000)] });
    expect(big1[0]).toMatchObject({ type: "sent_ack", msg_id: "BIG1", queued: true });
    const big2 = await h.send(aWs, { type: "send", to: bob.fpr, msg_id: "BIG2", blocks: ["B".repeat(35000)] });
    expect(big2[0]).toMatchObject({ type: "error", code: "queue_full" });

    // RFC 9580 v6 key (64-hex) parses and authenticates cleanly
    const v6 = await openpgp.generateKey({
      type: "curve25519",
      userIDs: [{ name: "v6user", email: "v6@example.com" }],
      format: "armored",
      config: { v6Keys: true },
    });
    const v6Priv = await openpgp.readPrivateKey({ armoredKey: v6.privateKey });
    const v6Pub = await openpgp.readKey({ armoredKey: v6.publicKey });
    const v6Fpr = v6Pub.getFingerprint().toLowerCase();
    expect(v6Fpr.length).toBe(64);
    const v6Conn = await h.openSocket();
    const v6Sig = await signDetachedB64(v6Priv, authPayload("pigeon-register", v6Fpr, String(v6Conn.hello.nonce)));
    const v6Res = await h.send(v6Conn.ws, {
      type: "register",
      fingerprint: v6Fpr,
      public_key: v6.publicKey,
      sig_b64: v6Sig,
      secret: "s",
    });
    expect(v6Res[0].type).toBe("register_ok");
  });

  it("WRELAY-P1-01: never leapfrogs lastFlushedId past un-flushed backlog on live send or deleted-row ack", async () => {
    const h = createHarness({ RELAY_SECRET: "s", QUEUE_MAX: "200" });
    const reg = async (u: TestUser) => {
      const { ws, hello } = await h.openSocket();
      const sig = await signDetachedB64(u.priv, authPayload("pigeon-register", u.fpr, String(hello.nonce)));
      const res = await h.send(ws, { type: "register", fingerprint: u.fpr, public_key: u.pub, sig_b64: sig, secret: "s" });
      expect(res[0].type).toBe("register_ok");
      return { ws, token: String(res[0].token) };
    };
    const a = await reg(alice);
    const b = await reg(bob);
    b.ws.close();
    h.sockets.delete(b.ws);

    // Queue 70 messages offline (M_1..M_70)
    let fakeNow = Date.now();
    const nowSpy = vi.spyOn(Date, "now").mockImplementation(() => fakeNow);
    for (let i = 1; i <= 70; i++) {
      if (i > 1 && i % 20 === 0) fakeNow += 1100;
      const ack = await h.send(a.ws, { type: "send", to: bob.fpr, msg_id: `P1_${i}`, blocks: [`B_${i}`] });
      expect(ack[0]).toMatchObject({ type: "sent_ack", msg_id: `P1_${i}`, queued: true });
    }
    nowSpy.mockRestore();

    // Bob reconnects -> receives P1_1..P1_64 (inFlight=64, lastFlushedId=64)
    const b2 = await h.openSocket();
    const initFrames = await h.send(b2.ws, { type: "resume", token: b.token });
    const received = new Map<string, number>();
    for (const f of initFrames) {
      if (f.type === "message") received.set(String(f.msg_id), Number(f.queue_id));
    }
    expect(received.size).toBe(64);
    const firstId = received.get("P1_1")!;
    const secondId = received.get("P1_2")!;

    // Simulate multi-device delete of P1_1 before dev1 ACKs it
    h.sql.exec("DELETE FROM queue WHERE id = ?", firstId);
    const ack1Frames = await h.send(b2.ws, { type: "ack", ids: [firstId] });
    expect(ack1Frames[0]).toMatchObject({ type: "ack_ok", deleted: 0 });
    // Even though deleted=0, removedFromInFlight=1 MUST trigger flushQueue -> P1_65 delivered in FIFO order
    const flushedAfterDeletedAck = ack1Frames.filter((f) => f.type === "message");
    expect(flushedAfterDeletedAck).toHaveLength(1);
    expect(flushedAfterDeletedAck[0].msg_id).toBe("P1_65");
    received.set(String(flushedAfterDeletedAck[0].msg_id), Number(flushedAfterDeletedAck[0].queue_id));

    // Now force inFlight=63 (removing P1_2 from attachment while backlog P1_66..P1_70 remains un-flushed)
    h.sql.exec("DELETE FROM queue WHERE id = ?", secondId);
    const att = b2.ws.deserializeAttachment() as { nonce: string; fpr: string; inFlight: number[]; lastFlushedId: number };
    att.inFlight = att.inFlight.filter((id) => id !== secondId);
    b2.ws.serializeAttachment(att);

    // Alice sends live P1_71 while P1_66..P1_70 are still un-flushed -> MUST NOT leapfrog lastFlushedId to 71
    const liveAck = await h.send(a.ws, { type: "send", to: bob.fpr, msg_id: "P1_71", blocks: ["B_71"] });
    expect(liveAck[0]).toMatchObject({ type: "sent_ack", msg_id: "P1_71", queued: true });
    const b2Push = b2.ws.drain().filter((f) => f.type === "message");
    expect(b2Push).toHaveLength(1);
    expect(b2Push[0].msg_id).toBe("P1_66");
    received.set(String(b2Push[0].msg_id), Number(b2Push[0].queue_id));

    // Drain remaining batches via ACK until queue empty
    let pendingIds = [...received.values()];
    for (let round = 0; round < 5 && pendingIds.length > 0; round++) {
      const resp = await h.send(b2.ws, { type: "ack", ids: pendingIds });
      pendingIds = [];
      for (const f of resp) {
        if (f.type === "message") {
          received.set(String(f.msg_id), Number(f.queue_id));
          pendingIds.push(Number(f.queue_id));
        }
      }
    }

    // All 71 messages (P1_1..P1_71) received and 0 rows left stuck in SQLite
    expect(received.size).toBe(71);
    for (let i = 1; i <= 71; i++) {
      expect(received.has(`P1_${i}`)).toBe(true);
    }
    const leftCount = Number(
      h.sql.exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM queue WHERE to_fpr = ?", bob.fpr).one().cnt,
    );
    expect(leftCount).toBe(0);
  });

  it("WRELAY-P1-02: blocks key_lookup, DM send, and group fanout to fingerprints removed from ALLOWED_FPRS", async () => {
    const h = createHarness({ ALLOWED_FPRS: `${alice.fpr},${bob.fpr},${charlie.fpr}` });
    const reg = async (u: TestUser) => {
      const { ws, hello } = await h.openSocket();
      const sig = await signDetachedB64(u.priv, authPayload("pigeon-register", u.fpr, String(hello.nonce)));
      expect((await h.send(ws, { type: "register", fingerprint: u.fpr, public_key: u.pub, sig_b64: sig }))[0].type).toBe("register_ok");
      return ws;
    };
    const aWs = await reg(alice);
    await reg(bob);
    const cWs = await reg(charlie);

    const gCreated = await h.send(aWs, { type: "group_create", name: "白名单测试群", members: [bob.fpr, charlie.fpr] });
    const groupId = String(gCreated[0].group_id);
    cWs.drain();

    // Restart DO with ALLOWED_FPRS excluding Bob
    const restrictedCtx = {
      storage: {
        sql: h.sql,
        async getAlarm() { return null; },
        async setAlarm() {},
      },
      blockConcurrencyWhile<T>(cb: () => Promise<T>): Promise<T> { return cb(); },
      acceptWebSocket() {},
      getWebSockets: () => [...h.sockets].filter((s) => !s.closed),
    } as unknown as DurableObjectState;
    const restrictedRelay = new PigeonRelayDO(restrictedCtx, {
      RELAY: {} as DurableObjectNamespace<PigeonRelayDO>,
      ALLOWED_FPRS: `${alice.fpr},${charlie.fpr}`,
    });

    const sendRestricted = async (ws: FakeWebSocket, frame: Record<string, unknown>) => {
      await restrictedRelay.webSocketMessage(ws as unknown as WebSocket, JSON.stringify(frame));
      return ws.drain();
    };

    // key_lookup hides removed Bob
    const lookupRes = await sendRestricted(aWs, { type: "key_lookup", fingerprint: bob.fpr });
    expect(lookupRes[0]).toMatchObject({ type: "key", fingerprint: bob.fpr, public_key: null, bundle: null });

    // DM send to removed Bob fails closed with target_not_allowed, keeps sender alive, and writes 0 rows
    const dmRes = await sendRestricted(aWs, { type: "send", to: bob.fpr, msg_id: "DM_BLOCKED", blocks: ["X"] });
    expect(dmRes[0]).toMatchObject({
      type: "error",
      code: "target_not_allowed",
      op: "send",
      msg_id: "DM_BLOCKED",
      target: bob.fpr,
    });
    expect(aWs.closed).toBe(false);
    expect(
      Number(h.sql.exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM queue WHERE to_fpr = ?", bob.fpr).one().cnt),
    ).toBe(0);

    // Group send skips removed Bob while still delivering cleanly to allowed Charlie
    const grpRes = await sendRestricted(aWs, { type: "send", to: groupId, msg_id: "GRP_FILTERED", blocks: ["Y"] });
    expect(grpRes[0]).toMatchObject({ type: "sent_ack", msg_id: "GRP_FILTERED", to: groupId });
    expect(
      Number(h.sql.exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM queue WHERE to_fpr = ?", bob.fpr).one().cnt),
    ).toBe(0);
    expect(
      Number(h.sql.exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM queue WHERE to_fpr = ? AND msg_id = 'GRP_FILTERED'", charlie.fpr).one().cnt),
    ).toBe(1);
    const charlieFrames = cWs.drain();
    expect(charlieFrames.some((f) => f.type === "message" && f.msg_id === "GRP_FILTERED")).toBe(true);
  });

  it("P1-02/P1-04/P1-05/P2-03: target errors keep sender authed, update_bundle refreshes gen 2, group batch is atomic, and expired inFlight slots recover", async () => {
    const h = createHarness({ ALLOW_PUBLIC_RELAY: "true", QUEUE_MAX: "10", QUEUE_TTL_SECS: "60" });
    const aConn = await h.openSocket();
    const bConn = await h.openSocket();
    const cConn = await h.openSocket();

    const b1 = await makeSignedBundle(alice, undefined, { gen: 1 });
    const regA = await h.send(aConn.ws, {
      type: "register",
      fingerprint: alice.fpr,
      public_key: alice.pub,
      bundle: b1,
      sig_b64: await signDetachedB64(alice.priv, authPayload("pigeon-register", alice.fpr, String(aConn.hello.nonce))),
    });
    expect(regA[0]).toMatchObject({ type: "register_ok", bundle_gen: 1 });

    // P1-02: group_create with unregistered contact emits target_unknown_account and keeps Alice authenticated
    const badGrp = await h.send(aConn.ws, { type: "group_create", name: "测试", members: [charlie.fpr] });
    expect(badGrp[0]).toMatchObject({ type: "error", code: "target_unknown_account", op: "group_create", target: charlie.fpr });
    expect((await h.send(aConn.ws, { type: "ping" }))[0]).toEqual({ type: "pong" });
    expect((await h.send(aConn.ws, { type: "key_lookup", fingerprint: alice.fpr }))[0]).toMatchObject({
      type: "key",
      fingerprint: alice.fpr,
      bundle: b1,
    });

    // P1-04: update_bundle upgrades to gen 2 and second client observes gen 2
    const b2 = await makeSignedBundle(alice, undefined, { gen: 2 });
    const upd = await h.send(aConn.ws, { type: "update_bundle", bundle: b2 });
    expect(upd[0]).toMatchObject({ type: "bundle_ok", generation: 2 });
    await h.send(bConn.ws, {
      type: "register",
      fingerprint: bob.fpr,
      public_key: bob.pub,
      sig_b64: await signDetachedB64(bob.priv, authPayload("pigeon-register", bob.fpr, String(bConn.hello.nonce))),
    });
    const bLookup = await h.send(bConn.ws, { type: "key_lookup", fingerprint: alice.fpr });
    expect(bLookup[0]).toMatchObject({ type: "key", fingerprint: alice.fpr, bundle: b2 });

    await h.send(cConn.ws, {
      type: "register",
      fingerprint: charlie.fpr,
      public_key: charlie.pub,
      sig_b64: await signDetachedB64(charlie.priv, authPayload("pigeon-register", charlie.fpr, String(cConn.hello.nonce))),
    });
    // Also add 4th user dave so we test FIRST, MIDDLE, LAST full-inbox positions in sorted order
    const dave = await makeUser("dave");
    const dConn = await h.openSocket();
    await h.send(dConn.ws, {
      type: "register",
      fingerprint: dave.fpr,
      public_key: dave.pub,
      sig_b64: await signDetachedB64(dave.priv, authPayload("pigeon-register", dave.fpr, String(dConn.hello.nonce))),
    });

    const gCreated = await h.send(aConn.ws, {
      type: "group_create",
      name: "原子群",
      members: [bob.fpr, charlie.fpr, dave.fpr],
    });
    const groupId = String(gCreated[0].group_id);
    const sortedRecipients = [bob.fpr, charlie.fpr, dave.fpr].sort();
    bConn.ws.drain();
    cConn.ws.drain();
    dConn.ws.drain();

    // P1-05: test full inbox at FIRST, MIDDLE, LAST recipient positions
    const batchBaseNow = Date.now();
    const batchClock = vi.spyOn(Date, "now").mockReturnValue(batchBaseNow);
    for (let pos = 0; pos < 3; pos++) {
      batchClock.mockReturnValue(batchBaseNow + (pos + 1) * 5_000);
      const fullFpr = sortedRecipients[pos];
      for (let i = 0; i < 10; i++) {
        await h.send(aConn.ws, { type: "send", to: fullFpr, msg_id: `FILL_${pos}_${i}`, blocks: ["F"] });
      }
      bConn.ws.drain();
      cConn.ws.drain();
      dConn.ws.drain();
      const beforeRows = Number(h.sql.exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM queue").one().cnt);
      const grpAttempt = await h.send(aConn.ws, {
        type: "send",
        to: groupId,
        msg_id: `ATOMIC_FAIL_${pos}`,
        blocks: ["BLK"],
      });
      expect(grpAttempt[0]).toMatchObject({ type: "error", code: "queue_full", op: "send", msg_id: `ATOMIC_FAIL_${pos}` });
      const afterRows = Number(h.sql.exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM queue").one().cnt);
      expect(afterRows).toBe(beforeRows);
      expect(bConn.ws.drain()).toEqual([]);
      expect(cConn.ws.drain()).toEqual([]);
      expect(dConn.ws.drain()).toEqual([]);

      // Free slots and retry cleanly
      const ids = h.sql
        .exec<{ id: number }>("SELECT id FROM queue WHERE to_fpr = ? ORDER BY id ASC", fullFpr)
        .toArray()
        .map((r) => Number(r.id));
      h.sql.exec("DELETE FROM queue WHERE to_fpr = ?", fullFpr);
      expect(ids.length).toBe(10);
      const retry = await h.send(aConn.ws, {
        type: "send",
        to: groupId,
        msg_id: `ATOMIC_OK_${pos}`,
        blocks: ["OK"],
      });
      expect(retry[0]).toMatchObject({ type: "sent_ack", msg_id: `ATOMIC_OK_${pos}`, to: groupId });
      h.sql.exec("DELETE FROM queue");
      bConn.ws.drain();
      cConn.ws.drain();
      dConn.ws.drain();
    }
    batchClock.mockRestore();

    // P2-03: fill 64 inFlight slots, expire TTL, reconstruct DO, run alarm, verify next live send delivers
    const baseNow = Date.now();
    const hTtl = createHarness({ ALLOW_PUBLIC_RELAY: "true", QUEUE_MAX: "100", QUEUE_TTL_SECS: "60" });
    const sA = await hTtl.openSocket();
    const sB = await hTtl.openSocket();
    await hTtl.send(sA.ws, {
      type: "register",
      fingerprint: alice.fpr,
      public_key: alice.pub,
      sig_b64: await signDetachedB64(alice.priv, authPayload("pigeon-register", alice.fpr, String(sA.hello.nonce))),
    });
    await hTtl.send(sB.ws, {
      type: "register",
      fingerprint: bob.fpr,
      public_key: bob.pub,
      sig_b64: await signDetachedB64(bob.priv, authPayload("pigeon-register", bob.fpr, String(sB.hello.nonce))),
    });
    const nowSpy = vi.spyOn(Date, "now").mockReturnValue(baseNow);
    for (let i = 0; i < 64; i++) {
      nowSpy.mockReturnValue(baseNow + Math.floor(i / 20) * 2_000);
      await hTtl.send(sA.ws, { type: "send", to: bob.fpr, msg_id: `WIN_${i}`, blocks: ["W"] });
    }
    expect(sB.ws.drain().filter((f) => f.type === "message").length).toBe(64);
    expect((sB.ws.attachment as { inFlight: number[] }).inFlight.length).toBe(64);

    // Advance past 60s TTL, reconstruct DO from same sql & sockets, run alarm
    nowSpy.mockReturnValue(baseNow + 120_000);
    const reconstructedCtx = {
      storage: {
        sql: hTtl.sql,
        async getAlarm() { return null; },
        async setAlarm() {},
      },
      blockConcurrencyWhile<T>(cb: () => Promise<T>): Promise<T> { return cb(); },
      acceptWebSocket() {},
      getWebSockets: () => [...hTtl.sockets].filter((s) => !s.closed),
    } as unknown as DurableObjectState;
    const reconstructed = new PigeonRelayDO(reconstructedCtx, {
      RELAY: {} as DurableObjectNamespace<PigeonRelayDO>,
      ALLOW_PUBLIC_RELAY: "true",
      QUEUE_MAX: "100",
      QUEUE_TTL_SECS: "60",
    });
    await reconstructed.alarm();
    expect(Number(hTtl.sql.exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM queue").one().cnt)).toBe(0);

    await reconstructed.webSocketMessage(
      sA.ws as unknown as WebSocket,
      JSON.stringify({ type: "send", to: bob.fpr, msg_id: "AFTER_EXPIRE", blocks: ["NEW"] }),
    );
    const bAfter = sB.ws.drain();
    expect(bAfter.some((f) => f.type === "message" && f.msg_id === "AFTER_EXPIRE")).toBe(true);
    nowSpy.mockRestore();
  });

  it("P1-03: validateBundle strictly enforces typed array schemas for optional certs and revocations", async () => {
    const validEdSig = bytesToBase64(new Uint8Array(64).fill(1));
    const validPqSig = bytesToBase64(new Uint8Array(3309).fill(2));
    const validCert = {
      v: 1,
      org: "acme",
      subject: bob.fpr,
      subjectPq: "ab".repeat(32),
      role: "member",
      notBefore: 1000,
      notAfter: 9000,
      issuer: alice.fpr,
      sigs: { ed: validEdSig, pq: validPqSig },
    };
    const validRev = {
      v: 1,
      subject: bob.fpr,
      by: alice.fpr,
      at: 2000,
      reason: "rotated",
      sigs: { ed: validEdSig, pq: validPqSig },
    };

    // Valid array entries pass
    const okBundle = await makeSignedBundle(alice, { certs: [validCert], revocations: [validRev] });
    await expect(validateBundle(okBundle, alice.fpr)).resolves.toMatchObject({ generation: 1 });

    // Object-valued certs/revocations (rejected by Rust BundleV2) MUST be rejected
    const objCerts = await makeSignedBundle(alice, { certs: { bad: true } });
    await expect(validateBundle(objCerts, alice.fpr)).rejects.toThrow(/certs/);
    const objRevs = await makeSignedBundle(alice, { revocations: { bad: true } });
    await expect(validateBundle(objRevs, alice.fpr)).rejects.toThrow(/revocations/);

    // Null and malformed entries MUST be rejected
    const nullCerts = await makeSignedBundle(alice, { certs: null });
    await expect(validateBundle(nullCerts, alice.fpr)).rejects.toThrow(/certs/);
    const badRoleCert = await makeSignedBundle(alice, { certs: [{ ...validCert, role: "superadmin" }] });
    await expect(validateBundle(badRoleCert, alice.fpr)).rejects.toThrow(/certs\[0\]/);
    const badRevTime = await makeSignedBundle(alice, { revocations: [{ ...validRev, at: "2000" }] });
    await expect(validateBundle(badRevTime, alice.fpr)).rejects.toThrow(/revocations\[0\]/);
    const badCertSig = await makeSignedBundle(alice, {
      certs: [{ ...validCert, sigs: { ed: bytesToBase64(new Uint8Array(63)), pq: validPqSig } }],
    });
    await expect(validateBundle(badCertSig, alice.fpr)).rejects.toThrow(/sigs\.ed/);
  });
});
