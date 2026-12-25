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
import { validatePushWebhookUrl } from "../src/push";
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

function createSqliteAdapter(): SqlStorageLike & { transactionSync: <T>(fn: () => T) => T; execRaw: (sql: string) => void } {
  const db = new DatabaseSync(":memory:");
  let spSeq = 0;
  return {
    execRaw(sql: string) {
      db.exec(sql);
    },
    transactionSync<T>(fn: () => T): T {
      const sp = `sp_${++spSeq}`;
      db.exec(`SAVEPOINT ${sp}`);
      try {
        const res = fn();
        db.exec(`RELEASE SAVEPOINT ${sp}`);
        return res;
      } catch (err) {
        try {
          db.exec(`ROLLBACK TO SAVEPOINT ${sp}`);
          db.exec(`RELEASE SAVEPOINT ${sp}`);
        } catch {
          // ignore
        }
        throw err;
      }
    },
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
      if (upper.startsWith("SELECT ") || upper.startsWith("PRAGMA ")) {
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
      transactionSync<T>(fn: () => T): T {
        return sql.transactionSync(fn);
      },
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

interface BundleAnchorKeys {
  edSk: Uint8Array;
  dsa: { publicKey: Uint8Array; secretKey: Uint8Array };
  xSk?: Uint8Array;
  kem?: { publicKey: Uint8Array; secretKey: Uint8Array };
}

function makeBundleAnchorKeys(withFixedEncap = false): BundleAnchorKeys {
  return {
    edSk: crypto.getRandomValues(new Uint8Array(32)),
    dsa: ml_dsa65.keygen(),
    ...(withFixedEncap ? { xSk: crypto.getRandomValues(new Uint8Array(32)), kem: ml_kem768.keygen() } : {}),
  };
}

async function makeSignedBundle(
  user: TestUser,
  overrides?: Record<string, unknown>,
  opts?: { gen?: number; omitSigs?: boolean; omitPgpSig?: boolean; createdAt?: number; anchor?: BundleAnchorKeys },
): Promise<string> {
  const edSk = opts?.anchor?.edSk ?? crypto.getRandomValues(new Uint8Array(32));
  const edPk = bytesToBase64(ed25519.getPublicKey(edSk));
  const xSk = opts?.anchor?.xSk ?? crypto.getRandomValues(new Uint8Array(32));
  const xPk = bytesToBase64(x25519.getPublicKey(xSk));
  const dsa = opts?.anchor?.dsa ?? ml_dsa65.keygen();
  const mldsaPk = bytesToBase64(dsa.publicKey);
  const kem = opts?.anchor?.kem ?? ml_kem768.keygen();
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
    expect(cfg.queueMax).toBe(10000);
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
      directory_enabled: true,
      device_sync_enabled: true,
      push_wakeup_enabled: true,
      blob_bypass_enabled: false,
      blob_max_bytes: 0,
      limits: {
        max_blocks: 512,
        max_block_bytes: 16384,
        max_group_members: 128,
        queue_max: 2000,
        max_queue_bytes_per_recipient: 64 * 1024 * 1024,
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

    const aliceAnchor = makeBundleAnchorKeys();
    const b1 = await makeSignedBundle(alice, undefined, { gen: 1, anchor: aliceAnchor });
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

    // P1-04: update_bundle upgrades to gen 2 (same PQ anchor) and second client observes gen 2
    const b2 = await makeSignedBundle(alice, undefined, { gen: 2, anchor: aliceAnchor });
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

  it("目录隐私控制：v1->v2 迁移保留全量数据、ALLOW_DIRECTORY 默认策略与非法值拒绝", async () => {
    // 1) ALLOW_DIRECTORY 默认值策略
    expect(parseRelayConfig({ RELAY_SECRET: "s1" }).allowDirectory).toBe(true);
    expect(parseRelayConfig({ ALLOWED_FPRS: alice.fpr }).allowDirectory).toBe(true);
    expect(parseRelayConfig({ RELAY_SECRET: "s1", ALLOW_DIRECTORY: "false" }).allowDirectory).toBe(false);
    expect(parseRelayConfig({ RELAY_SECRET: "s1", ALLOW_DIRECTORY: "0" }).allowDirectory).toBe(false);
    expect(parseRelayConfig({ ALLOW_PUBLIC_RELAY: "true" }).allowDirectory).toBe(false);
    expect(parseRelayConfig({ ALLOW_PUBLIC_RELAY: "true", ALLOW_DIRECTORY: "true" }).allowDirectory).toBe(true);
    expect(parseRelayConfig({ ALLOW_PUBLIC_RELAY: "true", ALLOW_DIRECTORY: "1" }).allowDirectory).toBe(true);
    expect(() => parseRelayConfig({ RELAY_SECRET: "s1", ALLOW_DIRECTORY: "yes-raw-secret-value" })).toThrowError(
      /ALLOW_DIRECTORY/,
    );
    try {
      parseRelayConfig({ RELAY_SECRET: "s1", ALLOW_DIRECTORY: "yes-raw-secret-value" });
    } catch (e) {
      expect(String(e)).not.toContain("yes-raw-secret-value");
    }

    // 2) v1 -> v2 SQLite 幂等迁移保留 accounts / groups / group_members / queue / sessions / nonces
    const sql = createSqliteAdapter();
    sql.exec(`
      CREATE TABLE _relay_schema_migrations (id INTEGER PRIMARY KEY, applied_at INTEGER NOT NULL);
      CREATE TABLE accounts (
        fingerprint TEXT PRIMARY KEY,
        public_key TEXT NOT NULL,
        bundle TEXT,
        created_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL
      );
      CREATE TABLE groups (id TEXT PRIMARY KEY, name TEXT NOT NULL, creator TEXT NOT NULL, created_at INTEGER NOT NULL);
      CREATE TABLE group_members (group_id TEXT NOT NULL, fingerprint TEXT NOT NULL, PRIMARY KEY (group_id, fingerprint));
      CREATE TABLE queue (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        to_fpr TEXT NOT NULL,
        from_fpr TEXT NOT NULL,
        group_id TEXT,
        msg_id TEXT NOT NULL,
        blocks TEXT NOT NULL,
        byte_size INTEGER NOT NULL DEFAULT 0,
        created_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL
      );
      CREATE TABLE sessions (token_hash TEXT PRIMARY KEY, fingerprint TEXT NOT NULL, created_at INTEGER NOT NULL);
      CREATE TABLE nonces (nonce TEXT PRIMARY KEY, expires_at INTEGER NOT NULL);
    `);
    sql.exec("INSERT INTO _relay_schema_migrations (id, applied_at) VALUES (1, 1000)");
    sql.exec(
      "INSERT INTO accounts (fingerprint, public_key, bundle, created_at, updated_at) VALUES (?, ?, NULL, 1000, 1000)",
      alice.fpr,
      alice.pub,
    );
    sql.exec("INSERT INTO groups (id, name, creator, created_at) VALUES ('g_keep', '留存群', ?, 1000)", alice.fpr);
    sql.exec("INSERT INTO group_members (group_id, fingerprint) VALUES ('g_keep', ?)", alice.fpr);
    sql.exec(
      "INSERT INTO queue (to_fpr, from_fpr, group_id, msg_id, blocks, byte_size, created_at, expires_at) VALUES (?, ?, NULL, 'm_keep', '[\"b\"]', 5, 1000, 9999999999999)",
      alice.fpr,
      bob.fpr,
    );
    sql.exec("INSERT INTO sessions (token_hash, fingerprint, created_at) VALUES ('tokhash', ?, 1000)", alice.fpr);
    sql.exec("INSERT INTO nonces (nonce, expires_at) VALUES ('n_keep', 9999999999999)");

    migrateRelaySchema(sql);
    migrateRelaySchema(sql); // 二次执行须完全幂等

    const maxVer = Number(sql.exec<{ v: number }>("SELECT MAX(id) AS v FROM _relay_schema_migrations").one().v);
    expect(maxVer).toBe(7);
    const accRow = sql
      .exec<{ fingerprint: string; discoverable: number }>("SELECT fingerprint, discoverable FROM accounts WHERE fingerprint = ?", alice.fpr)
      .one();
    expect(accRow.discoverable).toBe(1);
    expect(sql.exec<{ id: string }>("SELECT id FROM groups WHERE id = 'g_keep'").toArray()).toHaveLength(1);
    const keepQueueRow = sql
      .exec<{ msg_id: string; notify_sender: number }>("SELECT msg_id, notify_sender FROM queue WHERE msg_id = 'm_keep'")
      .one();
    expect(keepQueueRow).toEqual({ msg_id: "m_keep", notify_sender: 0 });
    expect(sql.exec<{ token_hash: string }>("SELECT token_hash FROM sessions WHERE token_hash = 'tokhash'").toArray()).toHaveLength(1);
    expect(sql.exec<{ nonce: string }>("SELECT nonce FROM nonces WHERE nonce = 'n_keep'").toArray()).toHaveLength(1);
  });

  it("同中继成员目录：零窗口隐藏注册、动态切换、搜索分页在线优先排序、白名单剔除与隐藏后仍可精确查找", async () => {
    const noEmailKey = await openpgp.generateKey({
      type: "ecc",
      curve: "curve25519Legacy",
      userIDs: [{ name: "无邮箱成员\u0007测试" }],
      format: "armored",
    });
    const noEmailPriv = await openpgp.readPrivateKey({ armoredKey: noEmailKey.privateKey });
    const noEmailPub = await openpgp.readKey({ armoredKey: noEmailKey.publicKey });
    const zoe: TestUser = { fpr: noEmailPub.getFingerprint().toLowerCase(), pub: noEmailKey.publicKey, priv: noEmailPriv };
    const excluded = await makeUser("excluded");
    const bobBundle = await makeSignedBundle(bob);

    // 1) 公开中继默认 directory_enabled=false
    const pubH = createHarness({ ALLOW_PUBLIC_RELAY: "true" });
    const pubHealth = (await (await pubH.relay.fetch(new Request("https://pub.example/health"))).json()) as Record<string, unknown>;
    expect(pubHealth.directory_enabled).toBe(false);
    const pubAlice = await pubH.openSocket();
    const pubReg = await pubH.send(pubAlice.ws, {
      type: "register",
      fingerprint: alice.fpr,
      public_key: alice.pub,
      sig_b64: await signDetachedB64(alice.priv, authPayload("pigeon-register", alice.fpr, String(pubAlice.hello.nonce))),
    });
    expect(pubReg[0]).toMatchObject({ type: "register_ok", discoverable: true, directory_enabled: false });
    const pubDir = await pubH.send(pubAlice.ws, { type: "directory_list", req_id: "r1" });
    expect(pubDir[0]).toEqual({ type: "directory", req_id: "r1", enabled: false, members: [], total: 0, has_more: false });

    // 2) 私人中继（RELAY_SECRET）默认 directory_enabled=true
    const privH = createHarness({
      RELAY_SECRET: "dir-secret",
      ALLOWED_FPRS: `${alice.fpr},${bob.fpr},${charlie.fpr},${zoe.fpr}`,
    });
    const privHealth = (await (await privH.relay.fetch(new Request("https://priv.example/health"))).json()) as Record<string, unknown>;
    expect(privHealth.directory_enabled).toBe(true);
    expect(privHealth.accounts).toBeUndefined();

    // 预置一个已被移出白名单的历史可发现账号，确保 directory_list 严格剔除
    privH.sql.exec(
      "INSERT INTO accounts (fingerprint, public_key, bundle, discoverable, created_at, updated_at) VALUES (?, ?, NULL, 1, 1000, 1000)",
      excluded.fpr,
      excluded.pub,
    );

    const aConn = await privH.openSocket();
    const aReg = await privH.send(aConn.ws, {
      type: "register",
      secret: "dir-secret",
      fingerprint: alice.fpr,
      public_key: alice.pub,
      sig_b64: await signDetachedB64(alice.priv, authPayload("pigeon-register", alice.fpr, String(aConn.hello.nonce))),
    });
    expect(aReg[0]).toMatchObject({ type: "register_ok", discoverable: true, directory_enabled: true });

    // 未授权 / 非法 discoverable 类型校验
    const badDisc = await privH.send(aConn.ws, { type: "set_discoverable", discoverable: "yes" });
    expect(badDisc[0]).toMatchObject({ type: "error", code: "bad_frame", op: "set_discoverable" });

    // Bob 注册且携带 BundleV2，默认可见
    const bConn = await privH.openSocket();
    await privH.send(bConn.ws, {
      type: "register",
      secret: "dir-secret",
      fingerprint: bob.fpr,
      public_key: bob.pub,
      bundle: bobBundle,
      sig_b64: await signDetachedB64(bob.priv, authPayload("pigeon-register", bob.fpr, String(bConn.hello.nonce))),
    });

    // Charlie 零窗口隐藏注册（discoverable: false）
    const cConn = await privH.openSocket();
    const cReg = await privH.send(cConn.ws, {
      type: "register",
      secret: "dir-secret",
      fingerprint: charlie.fpr,
      public_key: charlie.pub,
      discoverable: false,
      sig_b64: await signDetachedB64(charlie.priv, authPayload("pigeon-register", charlie.fpr, String(cConn.hello.nonce))),
    });
    expect(cReg[0]).toMatchObject({ type: "register_ok", discoverable: false, directory_enabled: true });
    const cToken = String(cReg[0].token);

    // Zoe 注册后下线（用于验证 online 优先排序与无邮箱 User ID 控制字符剥离）
    const zConn = await privH.openSocket();
    await privH.send(zConn.ws, {
      type: "register",
      secret: "dir-secret",
      fingerprint: zoe.fpr,
      public_key: zoe.pub,
      sig_b64: await signDetachedB64(zoe.priv, authPayload("pigeon-register", zoe.fpr, String(zConn.hello.nonce))),
    });
    zConn.ws.close();
    await privH.relay.webSocketClose(zConn.ws as unknown as WebSocket);

    // Alice 查询目录：应仅见 Bob（在线，has_bundle=true）与 Zoe（离线，display_name 去控制符），排除 Alice 自己、隐藏的 Charlie 和白名单外的 excluded
    const dirAll = await privH.send(aConn.ws, { type: "directory_list", req_id: "all-1" });
    expect(dirAll[0]).toMatchObject({
      type: "directory",
      req_id: "all-1",
      enabled: true,
      total: 2,
      has_more: false,
    });
    const members = dirAll[0].members as Array<Record<string, unknown>>;
    expect(members[0]).toEqual({
      fingerprint: bob.fpr,
      display_name: "bob",
      has_bundle: true,
      online: true,
    });
    expect(members[1]).toEqual({
      fingerprint: zoe.fpr,
      display_name: "无邮箱成员 测试",
      has_bundle: false,
      online: false,
    });

    // 搜索与分页
    const page1 = await privH.send(aConn.ws, { type: "directory_list", req_id: "p1", limit: 1, offset: 0 });
    expect(page1[0]).toMatchObject({ total: 2, has_more: true });
    expect((page1[0].members as Array<Record<string, unknown>>).map((m) => m.fingerprint)).toEqual([bob.fpr]);

    const search = await privH.send(aConn.ws, { type: "directory_list", req_id: "q1", query: zoe.fpr.slice(0, 8) });
    expect(search[0]).toMatchObject({ total: 1, has_more: false });
    expect((search[0].members as Array<Record<string, unknown>>)[0].fingerprint).toBe(zoe.fpr);

    // key_lookup 对隐藏但仍在白名单内的 Charlie 依然有效
    const lookupHidden = await privH.send(aConn.ws, { type: "key_lookup", fingerprint: charlie.fpr });
    expect(lookupHidden[0]).toMatchObject({ type: "key", fingerprint: charlie.fpr, public_key: charlie.pub.trim() });

    // Charlie resume 时不带 discoverable：保持隐藏！
    const cRes1 = await privH.openSocket();
    const cRes1Out = await privH.send(cRes1.ws, { type: "resume", token: cToken });
    expect(cRes1Out[0]).toMatchObject({ type: "auth_ok", discoverable: false, directory_enabled: true });

    // Charlie 在线动态切换为可见 -> visibility_ok -> 出现在目录
    const cShow = await privH.send(cRes1.ws, { type: "set_discoverable", discoverable: true });
    expect(cShow[0]).toEqual({ type: "visibility_ok", discoverable: true });
    const dirWithCharlie = await privH.send(aConn.ws, { type: "directory_list", query: "charlie" });
    expect(dirWithCharlie[0]).toMatchObject({ total: 1 });

    // Charlie auth 时传入 discoverable: false -> 立即隐藏（零暴露窗口）
    const cAuthHide = await privH.openSocket();
    const cAuthHideOut = await privH.send(cAuthHide.ws, {
      type: "auth",
      fingerprint: charlie.fpr,
      discoverable: false,
      sig_b64: await signDetachedB64(
        charlie.priv,
        authPayload("pigeon-auth", charlie.fpr, String(cAuthHide.hello.nonce)),
      ),
    });
    expect(cAuthHideOut[0]).toMatchObject({ type: "auth_ok", discoverable: false, directory_enabled: true });
    const dirAfterHide = await privH.send(aConn.ws, { type: "directory_list", query: "charlie" });
    expect(dirAfterHide[0]).toMatchObject({ total: 0 });

    // DIR-P2-01: directory_list 参数错误必须回显 req_id 以便并发请求精准关联
    const badQuery = await privH.send(aConn.ws, {
      type: "directory_list",
      req_id: "req-bad-q",
      query: "x".repeat(129),
    });
    expect(badQuery[0]).toMatchObject({
      type: "error",
      code: "bad_frame",
      op: "directory_list",
      req_id: "req-bad-q",
    });

    // DIR-P1-03: 吊销与过期账号必须从 directory_list 排除（同时验证缓存后时钟越过过期时间立即隐藏）
    const revokedGen = await openpgp.generateKey({
      type: "ecc",
      curve: "curve25519Legacy",
      userIDs: [{ name: "RevokedUser", email: "revoked@example.com" }],
      format: "armored",
    });
    const revPriv = await openpgp.readPrivateKey({ armoredKey: revokedGen.privateKey });
    const { publicKey: revokedPubArmor } = await openpgp.revokeKey({
      key: revPriv,
      reasonForRevocation: { flag: openpgp.enums.reasonForRevocation.keyCompromised, string: "test" },
      format: "armored",
    });
    const revPubKey = await openpgp.readKey({ armoredKey: revokedPubArmor });
    const revFpr = revPubKey.getFingerprint().toLowerCase();

    const expGen = await openpgp.generateKey({
      type: "ecc",
      curve: "curve25519Legacy",
      userIDs: [{ name: "ExpiringUser", email: "exp@example.com" }],
      keyExpirationTime: 60,
      format: "armored",
    });
    const expPubKey = await openpgp.readKey({ armoredKey: expGen.publicKey });
    const expFpr = expPubKey.getFingerprint().toLowerCase();

    const lifecycleH = createHarness({ RELAY_SECRET: "life-sec" });
    const lAlice = await lifecycleH.openSocket();
    await lifecycleH.send(lAlice.ws, {
      type: "register",
      secret: "life-sec",
      fingerprint: alice.fpr,
      public_key: alice.pub,
      sig_b64: await signDetachedB64(alice.priv, authPayload("pigeon-register", alice.fpr, String(lAlice.hello.nonce))),
    });
    lifecycleH.sql.exec(
      "INSERT INTO accounts (fingerprint, public_key, bundle, discoverable, created_at, updated_at) VALUES (?, ?, NULL, 1, 1000, 1000)",
      revFpr,
      revokedPubArmor.trim(),
    );
    lifecycleH.sql.exec(
      "INSERT INTO accounts (fingerprint, public_key, bundle, discoverable, created_at, updated_at) VALUES (?, ?, NULL, 1, 1000, 1000)",
      expFpr,
      expGen.publicKey.trim(),
    );
    lifecycleH.sql.exec(
      "INSERT INTO accounts (fingerprint, public_key, bundle, discoverable, created_at, updated_at) VALUES (?, ?, NULL, 1, 1000, 1000)",
      bob.fpr,
      bob.pub.trim(),
    );

    const beforeExp = await lifecycleH.send(lAlice.ws, { type: "directory_list", req_id: "life-1" });
    const beforeFprs = (beforeExp[0].members as Array<{ fingerprint: string }>).map((m) => m.fingerprint);
    expect(beforeFprs).toContain(bob.fpr);
    expect(beforeFprs).toContain(expFpr);
    expect(beforeFprs).not.toContain(revFpr);

    // 推进时钟越过 ExpiringUser 过期时间（命中缓存后仍须 O(1) 立即排除）
    const realNow = Date.now();
    const clock = vi.spyOn(Date, "now").mockReturnValue(realNow + 120_000);
    try {
      const afterExp = await lifecycleH.send(lAlice.ws, { type: "directory_list", req_id: "life-2" });
      const afterFprs = (afterExp[0].members as Array<{ fingerprint: string }>).map((m) => m.fingerprint);
      expect(afterFprs).toEqual([bob.fpr]);
    } finally {
      clock.mockRestore();
    }

    // P2-6: 显式传入空白/仅空格 ALLOW_DIRECTORY 必须 fail-closed 报错
    expect(() => parseRelayConfig({ RELAY_SECRET: "s1", ALLOW_DIRECTORY: "   " })).toThrowError(/ALLOW_DIRECTORY/);
    expect(() => parseRelayConfig({ RELAY_SECRET: "s1", ALLOW_DIRECTORY: "" })).toThrowError(/ALLOW_DIRECTORY/);

    // P2-4: 拼接双公钥证书的存量异常行必须被严格排除
    const concatH = createHarness({ RELAY_SECRET: "cat-sec" });
    const catAlice = await concatH.openSocket();
    await concatH.send(catAlice.ws, {
      type: "register",
      secret: "cat-sec",
      fingerprint: alice.fpr,
      public_key: alice.pub,
      sig_b64: await signDetachedB64(alice.priv, authPayload("pigeon-register", alice.fpr, String(catAlice.hello.nonce))),
    });
    concatH.sql.exec(
      "INSERT INTO accounts (fingerprint, public_key, bundle, discoverable, created_at, updated_at) VALUES (?, ?, NULL, 1, 1000, 1000)",
      bob.fpr,
      `${bob.pub.trim()}\n${charlie.pub.trim()}`,
    );
    const catDir = await concatH.send(catAlice.ws, { type: "directory_list", req_id: "cat-1" });
    expect(catDir[0]).toMatchObject({ total: 0, members: [] });

    // P2-2: 显式 null 字段、限速与内部错误均保留 op 与 req_id
    const nullQuery = await concatH.send(catAlice.ws, { type: "directory_list", req_id: "null-q", query: null });
    expect(nullQuery[0]).toMatchObject({ type: "error", code: "bad_frame", op: "directory_list", req_id: "null-q" });
    const nullLimit = await concatH.send(catAlice.ws, { type: "directory_list", req_id: "null-l", limit: null });
    expect(nullLimit[0]).toMatchObject({ type: "error", code: "bad_frame", op: "directory_list", req_id: "null-l" });

    // 触发限速（每秒 30 帧）
    const rateH = createHarness({ RELAY_SECRET: "rate-sec" });
    const rAlice = await rateH.openSocket();
    await rateH.send(rAlice.ws, {
      type: "register",
      secret: "rate-sec",
      fingerprint: alice.fpr,
      public_key: alice.pub,
      sig_b64: await signDetachedB64(alice.priv, authPayload("pigeon-register", alice.fpr, String(rAlice.hello.nonce))),
    });
    const fixedClock = vi.spyOn(Date, "now").mockReturnValue(1_800_000_000_000);
    try {
      let rateErr: Record<string, unknown> | undefined;
      for (let i = 0; i < 35; i++) {
        const res = await rateH.send(rAlice.ws, { type: "directory_list", req_id: `rl-${i}` });
        if (res[0]?.code === "rate_limited") {
          rateErr = res[0];
          break;
        }
      }
      expect(rateErr).toMatchObject({ type: "error", code: "rate_limited", op: "directory_list" });
      expect(typeof rateErr?.req_id).toBe("string");
    } finally {
      fixedClock.mockRestore();
    }

    // P2-3: 签名子钥过期但主钥仍有效可签名时，热缓存与冷缓存必须一致保留该账号
    const subBase = await openpgp.generateKey({
      type: "ecc",
      curve: "curve25519Legacy",
      userIDs: [{ name: "SubkeyExpiry", email: "subexp@example.com" }],
      keyExpirationTime: 0,
      format: "armored",
    });
    const subPriv = await openpgp.readPrivateKey({ armoredKey: subBase.privateKey });
    const subUpdated = await subPriv.addSubkey({
      type: "ecc",
      curve: "curve25519Legacy",
      sign: true,
      keyExpirationTime: 60,
    });
    const subPubArmor = subUpdated.toPublic().armor().trim();
    const subFpr = subUpdated.getFingerprint().toLowerCase();

    const subH = createHarness({ RELAY_SECRET: "sub-sec" });
    const sAlice = await subH.openSocket();
    await subH.send(sAlice.ws, {
      type: "register",
      secret: "sub-sec",
      fingerprint: alice.fpr,
      public_key: alice.pub,
      sig_b64: await signDetachedB64(alice.priv, authPayload("pigeon-register", alice.fpr, String(sAlice.hello.nonce))),
    });
    subH.sql.exec(
      "INSERT INTO accounts (fingerprint, public_key, bundle, discoverable, created_at, updated_at) VALUES (?, ?, NULL, 1, 1000, 1000)",
      subFpr,
      subPubArmor,
    );
    const t0 = await subH.send(sAlice.ws, { type: "directory_list", req_id: "sub-t0" });
    expect((t0[0].members as Array<{ fingerprint: string }>).map((m) => m.fingerprint)).toEqual([subFpr]);

    const subNow = Date.now();
    const subClock = vi.spyOn(Date, "now").mockReturnValue(subNow + 120_000);
    try {
      // 热缓存重检
      const warm = await subH.send(sAlice.ws, { type: "directory_list", req_id: "sub-warm" });
      expect((warm[0].members as Array<{ fingerprint: string }>).map((m) => m.fingerprint)).toEqual([subFpr]);
      // 模拟重建 DO（冷缓存）
      const coldCtx = {
        storage: {
          sql: subH.sql,
          async getAlarm() { return null; },
          async setAlarm() {},
        },
        blockConcurrencyWhile<T>(cb: () => Promise<T>): Promise<T> { return cb(); },
        acceptWebSocket() {},
        getWebSockets: () => [...subH.sockets].filter((s) => !s.closed),
      } as unknown as DurableObjectState;
      const coldRelay = new PigeonRelayDO(coldCtx, {
        RELAY: {} as DurableObjectNamespace<PigeonRelayDO>,
        RELAY_SECRET: "sub-sec",
      });
      await coldRelay.webSocketMessage(
        sAlice.ws as unknown as WebSocket,
        JSON.stringify({ type: "directory_list", req_id: "sub-cold" }),
      );
      const coldOut = sAlice.ws.drain();
      expect((coldOut[0].members as Array<{ fingerprint: string }>).map((m) => m.fingerprint)).toEqual([subFpr]);
    } finally {
      subClock.mockRestore();
    }
  });

  it("离线排队消息被接收方 ACK 后向在线发送方回推 delivered（私聊即时、群聊全员确认、白名单隔离）", async () => {
    const h = createHarness({ RELAY_SECRET: "dlv-sec" });

    // 先注册三方，再让 Bob 与 Carol 下线
    const a = await h.openSocket();
    await h.send(a.ws, {
      type: "register",
      secret: "dlv-sec",
      fingerprint: alice.fpr,
      public_key: alice.pub,
      sig_b64: await signDetachedB64(alice.priv, authPayload("pigeon-register", alice.fpr, String(a.hello.nonce))),
    });
    const bReg = await h.openSocket();
    const bRegOut = await h.send(bReg.ws, {
      type: "register",
      secret: "dlv-sec",
      fingerprint: bob.fpr,
      public_key: bob.pub,
      sig_b64: await signDetachedB64(bob.priv, authPayload("pigeon-register", bob.fpr, String(bReg.hello.nonce))),
    });
    const bToken = String(bRegOut[0].token);
    const cReg = await h.openSocket();
    const cRegOut = await h.send(cReg.ws, {
      type: "register",
      secret: "dlv-sec",
      fingerprint: charlie.fpr,
      public_key: charlie.pub,
      sig_b64: await signDetachedB64(charlie.priv, authPayload("pigeon-register", charlie.fpr, String(cReg.hello.nonce))),
    });
    const cToken = String(cRegOut[0].token);

    // 建三人群，随后 Bob 与 Charlie 断连离线
    const grpFrames = await h.send(a.ws, {
      type: "group_create",
      name: "交付测试群",
      members: [bob.fpr, charlie.fpr],
    });
    const gid = String(grpFrames.find((f) => f.type === "group_state")?.group_id);
    expect(gid.startsWith("g_")).toBe(true);
    bReg.ws.drain();
    cReg.ws.drain();
    bReg.ws.close();
    cReg.ws.close();

    // 1. 私聊离线排队 -> sent_ack(queued=true) -> Bob 重连冲刷并 ACK -> Alice 立即收到 delivered
    const dmAck = await h.send(a.ws, {
      type: "send",
      to: bob.fpr,
      msg_id: "DM-OFFLINE-1",
      blocks: ["blk-dm-1"],
    });
    expect(dmAck[0]).toEqual({ type: "sent_ack", msg_id: "DM-OFFLINE-1", to: bob.fpr, queued: true });

    // 2. 群聊离线排队 -> sent_ack(queued=true)
    const grpAck = await h.send(a.ws, {
      type: "send",
      to: gid,
      msg_id: "GRP-OFFLINE-1",
      blocks: ["blk-grp-1"],
    });
    expect(grpAck[0]).toEqual({ type: "sent_ack", msg_id: "GRP-OFFLINE-1", to: gid, queued: true });

    // Bob 上线收到 DM 与群消息
    const bOnline = await h.openSocket();
    const bFrames = await h.send(bOnline.ws, { type: "resume", token: bToken });
    const bDmMsg = bFrames.find((f) => f.type === "message" && f.msg_id === "DM-OFFLINE-1");
    const bGrpMsg = bFrames.find((f) => f.type === "message" && f.msg_id === "GRP-OFFLINE-1");
    expect(bDmMsg).toBeDefined();
    expect(bGrpMsg).toBeDefined();

    // Bob 确认两条消息：私聊应立刻向 Alice 回推 delivered；群聊尚有 Charlie 未确认，不得提前回推
    const bAckRes = await h.send(bOnline.ws, {
      type: "ack",
      ids: [Number(bDmMsg!.queue_id), Number(bGrpMsg!.queue_id)],
    });
    expect(bAckRes[0]).toEqual({ type: "ack_ok", deleted: 2 });
    const aAfterBob = a.ws.drain();
    expect(aAfterBob).toEqual([{ type: "delivered", msg_id: "DM-OFFLINE-1", to: bob.fpr }]);

    // Charlie 上线收到群消息并 ACK -> 全员确认，Alice 此时收到群消息 delivered
    const cOnline = await h.openSocket();
    const cFrames = await h.send(cOnline.ws, { type: "resume", token: cToken });
    const cGrpMsg = cFrames.find((f) => f.type === "message" && f.msg_id === "GRP-OFFLINE-1");
    expect(cGrpMsg).toBeDefined();
    const cAckRes = await h.send(cOnline.ws, { type: "ack", ids: [Number(cGrpMsg!.queue_id)] });
    expect(cAckRes[0]).toEqual({ type: "ack_ok", deleted: 1 });
    const aAfterCharlie = a.ws.drain();
    expect(aAfterCharlie).toEqual([{ type: "delivered", msg_id: "GRP-OFFLINE-1", to: gid }]);

    // 3. 在线直投消息（queued=false）被 ACK 后不得多发冗余 delivered 帧
    const liveAck = await h.send(a.ws, { type: "send", to: bob.fpr, msg_id: "DM-LIVE-1", blocks: ["blk-live"] });
    expect(liveAck[0]).toEqual({ type: "sent_ack", msg_id: "DM-LIVE-1", to: bob.fpr, queued: false });
    const liveMsg = bOnline.ws.drain().find((f) => f.type === "message" && f.msg_id === "DM-LIVE-1");
    expect(liveMsg).toBeDefined();
    await h.send(bOnline.ws, { type: "ack", ids: [Number(liveMsg!.queue_id)] });
    expect(a.ws.drain()).toEqual([]);

    // 4. 白名单剔除后的发送方不得收到 delivered，且旧连接被踢下线
    bOnline.ws.close();
    const kickAck = await h.send(a.ws, { type: "send", to: bob.fpr, msg_id: "DM-KICK-1", blocks: ["blk-kick"] });
    expect(kickAck[0]).toEqual({ type: "sent_ack", msg_id: "DM-KICK-1", to: bob.fpr, queued: true });
    const bOnline2 = await h.openSocket();
    const b2Frames = await h.send(bOnline2.ws, { type: "resume", token: bToken });
    const kickMsg = b2Frames.find((f) => f.type === "message" && f.msg_id === "DM-KICK-1");
    expect(kickMsg).toBeDefined();

    // 重建 DO，将 Alice 移出白名单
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
      ALLOWED_FPRS: `${bob.fpr},${charlie.fpr}`,
    });
    a.ws.drain();
    await restrictedRelay.webSocketMessage(
      bOnline2.ws as unknown as WebSocket,
      JSON.stringify({ type: "ack", ids: [Number(kickMsg!.queue_id)] }),
    );
    const aKickOut = a.ws.drain();
    expect(aKickOut.some((f) => f.type === "delivered")).toBe(false);
    expect(a.ws.closed).toBe(true);
  });

  it("多设备同步（Phase A）：v4 迁移保留数据、设备登记上限、按设备扇出与隔离 ACK、单次回推 delivered、sync_send、device_list/rename/revoke 踢下线、resume 绑定校验", async () => {
    const h = createHarness({ RELAY_SECRET: "dev-sec", MAX_GROUP_MEMBERS: "10" });

    // Helper: register user with optional device info
    async function registerDev(user: TestUser, deviceId?: string, deviceName?: string) {
      const sock = await h.openSocket();
      const sig = await signDetachedB64(user.priv, authPayload("pigeon-register", user.fpr, String(sock.hello.nonce)));
      const frames = await h.send(sock.ws, {
        type: "register",
        fingerprint: user.fpr,
        public_key: user.pub,
        sig_b64: sig,
        secret: "dev-sec",
        ...(deviceId !== undefined ? { device_id: deviceId } : {}),
        ...(deviceName !== undefined ? { device_name: deviceName } : {}),
      });
      return { ws: sock.ws, frames, ok: frames.find((f) => f.type === "register_ok") };
    }

    async function authDev(user: TestUser, deviceId: string, deviceName?: string) {
      const sock = await h.openSocket();
      const sig = await signDetachedB64(user.priv, authPayload("pigeon-auth", user.fpr, String(sock.hello.nonce)));
      const frames = await h.send(sock.ws, {
        type: "auth",
        fingerprint: user.fpr,
        sig_b64: sig,
        device_id: deviceId,
        ...(deviceName !== undefined ? { device_name: deviceName } : {}),
      });
      return { ws: sock.ws, frames, ok: frames.find((f) => f.type === "auth_ok") };
    }

    // 1. Reject invalid device_id format
    const badSock = await h.openSocket();
    const badSig = await signDetachedB64(alice.priv, authPayload("pigeon-register", alice.fpr, String(badSock.hello.nonce)));
    const badFrames = await h.send(badSock.ws, {
      type: "register",
      fingerprint: alice.fpr,
      public_key: alice.pub,
      sig_b64: badSig,
      secret: "dev-sec",
      device_id: "short!",
    });
    expect(badFrames[0].code).toBe("bad_frame");

    // 2. Register Alice on device A1 and Bob on B1 + B2
    const a1 = await registerDev(alice, "alice_dev_001", "MacBook\u0007 Pro");
    expect(a1.ok).toMatchObject({
      type: "register_ok",
      device_sync_enabled: true,
      device_id: "alice_dev_001",
      device_count: 1,
    });
    const a1Token = String(a1.ok!.token);

    // Register A2 notifies A1 via devices_changed
    const a2 = await authDev(alice, "alice_dev_002", "iPhone");
    expect(a2.ok).toMatchObject({
      type: "auth_ok",
      device_sync_enabled: true,
      device_id: "alice_dev_002",
      device_count: 2,
    });
    expect(a1.ws.drain()).toContainEqual({ type: "devices_changed", device_count: 2 });

    // Resume token binding check: device A2 cannot resume using A1's token!
    const badResume = await h.openSocket();
    const badResumeFrames = await h.send(badResume.ws, {
      type: "resume",
      token: a1Token,
      device_id: "alice_dev_002",
    });
    expect(badResumeFrames[0].code).toBe("bad_token");

    // Resume omitting device_id inherits A1's bound device_id cleanly
    const inheritResume = await h.openSocket();
    const inheritFrames = await h.send(inheritResume.ws, {
      type: "resume",
      token: a1Token,
    });
    expect(inheritFrames[0]).toMatchObject({
      type: "auth_ok",
      device_id: "alice_dev_001",
      device_count: 2,
    });
    inheritResume.ws.close();

    // Register Bob on B1 & B2, then disconnect both
    const b1 = await registerDev(bob, "bob_dev_001", "Bob Laptop");
    const b1Token = String(b1.ok!.token);
    const b2 = await authDev(bob, "bob_dev_002", "Bob Phone");
    const b2Token = String(b2.ok!.token);
    b1.ws.close();
    b2.ws.close();

    // 3. Per-device fan-out for offline DM & single delivered receipt across sibling devices
    const sendRes = await h.send(a1.ws, {
      type: "send",
      to: bob.fpr,
      msg_id: "MD-DM-1",
      blocks: ["blk-dm-1"],
    });
    expect(sendRes[0]).toEqual({ type: "sent_ack", msg_id: "MD-DM-1", to: bob.fpr, queued: true });

    // B1 comes online and receives MD-DM-1
    const b1Online = await h.openSocket();
    const b1OnlineFrames = await h.send(b1Online.ws, { type: "resume", token: b1Token, device_id: "bob_dev_001" });
    const b1Msg = b1OnlineFrames.find((f) => f.type === "message" && f.msg_id === "MD-DM-1");
    expect(b1Msg).toBeDefined();

    // B2 comes online and receives its OWN copy with a different queue_id
    const b2Online = await h.openSocket();
    const b2OnlineFrames = await h.send(b2Online.ws, { type: "resume", token: b2Token, device_id: "bob_dev_002" });
    const b2Msg = b2OnlineFrames.find((f) => f.type === "message" && f.msg_id === "MD-DM-1");
    expect(b2Msg).toBeDefined();
    expect(b2Msg!.queue_id).not.toBe(b1Msg!.queue_id);

    // Scoped ACK: B1 CANNOT ACK/delete B2's queue_id!
    const crossAck = await h.send(b1Online.ws, { type: "ack", ids: [Number(b2Msg!.queue_id)] });
    expect(crossAck[0]).toEqual({ type: "ack_ok", deleted: 0 });

    // B1 ACKs its own row -> Alice receives delivered ONCE
    const b1Ack = await h.send(b1Online.ws, { type: "ack", ids: [Number(b1Msg!.queue_id)] });
    expect(b1Ack[0]).toEqual({ type: "ack_ok", deleted: 1 });
    const a1Delivered = a1.ws.drain().filter((f) => f.type === "delivered");
    expect(a1Delivered).toEqual([{ type: "delivered", msg_id: "MD-DM-1", to: bob.fpr }]);

    // B2 ACKs its own row -> NO duplicate delivered emitted!
    const b2Ack = await h.send(b2Online.ws, { type: "ack", ids: [Number(b2Msg!.queue_id)] });
    expect(b2Ack[0]).toEqual({ type: "ack_ok", deleted: 1 });
    expect(a1.ws.drain().filter((f) => f.type === "delivered")).toEqual([]);

    // One device online, one offline -> queued: false, no delivered receipt
    b2Online.ws.close();
    const partialLive = await h.send(a1.ws, {
      type: "send",
      to: bob.fpr,
      msg_id: "MD-DM-2",
      blocks: ["blk-dm-2"],
    });
    expect(partialLive[0]).toEqual({ type: "sent_ack", msg_id: "MD-DM-2", to: bob.fpr, queued: false });
    const b1Msg2 = b1Online.ws.drain().find((f) => f.type === "message" && f.msg_id === "MD-DM-2");
    expect(b1Msg2).toBeDefined();
    await h.send(b1Online.ws, { type: "ack", ids: [Number(b1Msg2!.queue_id)] });
    expect(a1.ws.drain().filter((f) => f.type === "delivered")).toEqual([]);

    // 4. Self-sync: sync_send -> sync_message (live to A2, never back to A1)
    a2.ws.drain();
    const syncRes = await h.send(a1.ws, {
      type: "sync_send",
      msg_id: "SYNC-1",
      blocks: ["sync-blk-1"],
    });
    expect(syncRes[0]).toEqual({ type: "sync_ack", msg_id: "SYNC-1", delivered: 1, queued: 0 });
    expect(a1.ws.drain().some((f) => f.type === "sync_message")).toBe(false);
    const a2Sync = a2.ws.drain().find((f) => f.type === "sync_message" && f.msg_id === "SYNC-1");
    expect(a2Sync).toMatchObject({
      type: "sync_message",
      from_device_id: "alice_dev_001",
      msg_id: "SYNC-1",
      blocks: ["sync-blk-1"],
    });
    await h.send(a2.ws, { type: "ack", ids: [Number(a2Sync!.queue_id)] });

    // Unknown target_device_id -> unknown_device
    const badTarget = await h.send(a1.ws, {
      type: "sync_send",
      msg_id: "SYNC-BAD",
      target_device_id: "nonexistent_dev",
      blocks: ["x"],
    });
    expect(badTarget[0]).toMatchObject({
      type: "error",
      code: "unknown_device",
      op: "sync_send",
      msg_id: "SYNC-BAD",
      target_device_id: "nonexistent_dev",
    });

    // 5. Legacy client (no device_id) cannot call sync_send
    const legacy = await registerDev(charlie);
    expect(legacy.ok).toMatchObject({ type: "register_ok", device_id: "", device_count: 0, device_sync_enabled: true });
    const legacySync = await h.send(legacy.ws, { type: "sync_send", msg_id: "LS-1", blocks: ["b"] });
    expect(legacySync[0]).toMatchObject({ type: "error", code: "device_required", op: "sync_send", msg_id: "LS-1" });

    // 6. device_list, device_rename, cannot_revoke_self, device_revoke (kicks live socket + deletes queue & session)
    const listRes = await h.send(a1.ws, { type: "device_list", req_id: "dl-1" });
    expect(listRes[0].type).toBe("devices");
    expect(listRes[0].req_id).toBe("dl-1");
    const devArr = listRes[0].devices as Array<Record<string, unknown>>;
    expect(devArr).toHaveLength(2);
    expect(devArr[0]).toMatchObject({ device_id: "alice_dev_001", device_name: "MacBook  Pro", is_current: true, online: true });

    const renRes = await h.send(a1.ws, { type: "device_rename", req_id: "dr-1", device_name: "工作 MacBook" });
    expect(renRes[0]).toEqual({
      type: "device_ok",
      req_id: "dr-1",
      op: "device_rename",
      device_id: "alice_dev_001",
      device_name: "工作 MacBook",
    });

    const selfRevoke = await h.send(a1.ws, { type: "device_revoke", req_id: "rv-self", device_id: "alice_dev_001" });
    expect(selfRevoke[0]).toMatchObject({ type: "error", code: "cannot_revoke_self", op: "device_revoke", req_id: "rv-self" });

    // Queue a sync message for A2 before revoking A2? Better verify A2 is kicked & session deleted
    const revRes = await h.send(a1.ws, { type: "device_revoke", req_id: "rv-2", device_id: "alice_dev_002" });
    expect(revRes[0]).toEqual({
      type: "device_ok",
      req_id: "rv-2",
      op: "device_revoke",
      device_id: "alice_dev_002",
      device_count: 1,
    });
    expect(a2.ws.closed).toBe(true);
    expect(a2.ws.drain()).toContainEqual({
      type: "error",
      code: "device_revoked",
      message: "该设备已被其他设备移除",
    });
    const a2Token = String(a2.ok!.token);
    const revokedResume = await h.openSocket();
    const revokedFrames = await h.send(revokedResume.ws, { type: "resume", token: a2Token, device_id: "alice_dev_002" });
    expect(revokedFrames[0].code).toBe("bad_token");

    // 7. Enforces MAX_DEVICES_PER_ACCOUNT = 16
    for (let i = 2; i <= 16; i += 1) {
      const r = await authDev(alice, `alice_cap_${String(i).padStart(3, "0")}`, `Dev ${i}`);
      expect(r.ok?.type).toBe("auth_ok");
      r.ws.close();
    }
    const overCap = await authDev(alice, "alice_cap_017", "Too Many");
    expect(overCap.frames[0]).toMatchObject({ type: "error", code: "too_many_devices", op: "auth" });

    // 8. Group multi-device single delivered receipt + sync_send with 0 sibling devices returns delivered:0, queued:0
    const gCreateRes = await h.send(a1.ws, { type: "group_create", name: "多端群", members: [bob.fpr, charlie.fpr] });
    const gState = gCreateRes.find((f) => f.type === "group_state");
    expect(gState).toBeDefined();
    const gid = String(gState!.group_id);
    b1Online.ws.close();
    legacy.ws.close();
    await h.send(a1.ws, { type: "send", to: gid, msg_id: "MD-GRP-1", blocks: ["grp-blk"] });
    const b1Grp = await h.openSocket();
    const b1GrpFrames = await h.send(b1Grp.ws, { type: "resume", token: b1Token, device_id: "bob_dev_001" });
    const b1GrpMsg = b1GrpFrames.find((f) => f.type === "message" && f.msg_id === "MD-GRP-1");
    expect(b1GrpMsg).toBeDefined();
    const b2Grp = await h.openSocket();
    const b2GrpFrames = await h.send(b2Grp.ws, { type: "resume", token: b2Token, device_id: "bob_dev_002" });
    const b2GrpMsg = b2GrpFrames.find((f) => f.type === "message" && f.msg_id === "MD-GRP-1");
    expect(b2GrpMsg).toBeDefined();
    await h.send(b1Grp.ws, { type: "ack", ids: [Number(b1GrpMsg!.queue_id)] });
    expect(a1.ws.drain().filter((f) => f.type === "delivered")).toEqual([]);
    const cGrp = await h.openSocket();
    const cGrpFrames = await h.send(cGrp.ws, { type: "resume", token: String(legacy.ok!.token) });
    const cGrpMsg = cGrpFrames.find((f) => f.type === "message" && f.msg_id === "MD-GRP-1");
    expect(cGrpMsg).toBeDefined();
    await h.send(cGrp.ws, { type: "ack", ids: [Number(cGrpMsg!.queue_id)] });
    expect(a1.ws.drain().filter((f) => f.type === "delivered")).toEqual([{ type: "delivered", msg_id: "MD-GRP-1", to: gid }]);
    await h.send(b2Grp.ws, { type: "ack", ids: [Number(b2GrpMsg!.queue_id)] });
    expect(a1.ws.drain().filter((f) => f.type === "delivered")).toEqual([]);

    const revBob2 = await h.send(b1Grp.ws, { type: "device_revoke", device_id: "bob_dev_002" });
    expect(revBob2[0].type).toBe("device_ok");
    const soloSync = await h.send(b1Grp.ws, { type: "sync_send", msg_id: "SOLO-SYNC", blocks: ["b"] });
    expect(soloSync[0]).toEqual({ type: "sync_ack", msg_id: "SOLO-SYNC", delivered: 0, queued: 0 });
  });

  it("Round-1 审计回归（P1-01..04, P2-01..02）：旧版队列迁移、已移除设备 resume 拒绝、跨 kind 去重、部分满队不 DoS、register 不耗 nonce 与 req_id 保留", async () => {
    const h = createHarness({ RELAY_SECRET: "r1-sec", QUEUE_MAX: "10" });

    async function reg(user: TestUser, deviceId?: string) {
      const sock = await h.openSocket();
      const sig = await signDetachedB64(user.priv, authPayload("pigeon-register", user.fpr, String(sock.hello.nonce)));
      const frames = await h.send(sock.ws, {
        type: "register",
        fingerprint: user.fpr,
        public_key: user.pub,
        sig_b64: sig,
        secret: "r1-sec",
        ...(deviceId ? { device_id: deviceId, device_name: deviceId } : {}),
      });
      return { ws: sock.ws, nonce: String(sock.hello.nonce), frames, ok: frames.find((f) => f.type === "register_ok") };
    }

    async function login(user: TestUser, deviceId: string) {
      const sock = await h.openSocket();
      const sig = await signDetachedB64(user.priv, authPayload("pigeon-auth", user.fpr, String(sock.hello.nonce)));
      const frames = await h.send(sock.ws, {
        type: "auth",
        fingerprint: user.fpr,
        sig_b64: sig,
        device_id: deviceId,
        device_name: deviceId,
      });
      return { ws: sock.ws, frames, ok: frames.find((f) => f.type === "auth_ok") };
    }

    // [P1-01] Legacy account receives offline message BEFORE registering first device -> migrated cleanly!
    const aUser = await makeUser("a_r1");
    const bUser = await makeUser("b_r1");
    const cUser = await makeUser("c_r1");
    const a1 = await reg(aUser, "a_r1_dev_001");
    const bLegacy = await reg(bUser);
    const c1 = await reg(cUser, "c_r1_dev_001");
    bLegacy.ws.close();
    const preUpgrade = await h.send(a1.ws, { type: "send", to: bUser.fpr, msg_id: "PRE-UPG-1", blocks: ["old-blk"] });
    expect(preUpgrade[0]).toMatchObject({ type: "sent_ack", queued: true });
    // Now Bob upgrades and connects with first device_id -> receives PRE-UPG-1!
    const b1 = await login(bUser, "b_r1_dev_001");
    const migratedMsg = b1.frames.find((f) => f.type === "message" && f.msg_id === "PRE-UPG-1");
    expect(migratedMsg).toBeDefined();
    expect(await h.send(b1.ws, { type: "ack", ids: [Number(migratedMsg!.queue_id)] })).toEqual([
      { type: "ack_ok", deleted: 1 },
    ]);

    // [P1-02] Revoked device's bound token + explicit matching device_id MUST fail closed with bad_token (never recreate device!)
    const a2 = await login(aUser, "a_r1_dev_002");
    const a2Token = String(a2.ok!.token);
    await h.send(a1.ws, { type: "device_revoke", req_id: "rv-p102", device_id: "a_r1_dev_002" });
    const resumeRevoked = await h.openSocket();
    const resumeRevFrames = await h.send(resumeRevoked.ws, {
      type: "resume",
      token: a2Token,
      device_id: "a_r1_dev_002",
    });
    expect(resumeRevFrames[0]).toMatchObject({ type: "error", code: "bad_token" });
    expect(typeof resumeRevFrames[0].nonce).toBe("string");
    const listAfter = await h.send(a1.ws, { type: "device_list", req_id: "dl-p102" });
    expect((listAfter[0].devices as Array<Record<string, unknown>>).map((d) => d.device_id)).toEqual(["a_r1_dev_001"]);

    // [P1-03] Same msg_id across kind='msg' (self-send) and kind='sync' does NOT collide under idx_queue_dedup_v5
    const a2New = await login(aUser, "a_r1_dev_003");
    a1.ws.drain();
    a2New.ws.drain();
    const selfMsgRes = await h.send(a1.ws, { type: "send", to: aUser.fpr, msg_id: "SHARED-ID-1", blocks: ["msg-blk"] });
    expect(selfMsgRes.find((f) => f.type === "sent_ack")).toMatchObject({ type: "sent_ack", msg_id: "SHARED-ID-1" });
    const selfSyncRes = await h.send(a1.ws, { type: "sync_send", msg_id: "SHARED-ID-1", blocks: ["sync-blk"] });
    expect(selfSyncRes[0]).toMatchObject({ type: "sync_ack", msg_id: "SHARED-ID-1", delivered: 1, queued: 0 });
    const a2Got = a2New.ws.drain();
    expect(a2Got.some((f) => f.type === "message" && f.msg_id === "SHARED-ID-1")).toBe(true);
    expect(a2Got.some((f) => f.type === "sync_message" && f.msg_id === "SHARED-ID-1")).toBe(true);

    // [P1-04] Full offline secondary device does NOT DoS online primary device or group chat; all-full rolls back atomically
    const b2 = await login(bUser, "b_r1_dev_002");
    b2.ws.close();
    // Fill offline B2's queue to QUEUE_MAX = 10 while online B1 ACKs its own copies so B1 stays open
    for (let i = 0; i < 10; i += 1) {
      await h.send(a1.ws, { type: "send", to: bUser.fpr, msg_id: `FILL-B2-${i}`, blocks: ["f"] });
      const b1Msgs = b1.ws.drain().filter((f) => f.type === "message");
      if (b1Msgs.length > 0) {
        await h.send(b1.ws, { type: "ack", ids: b1Msgs.map((m) => Number(m.queue_id)) });
      }
    }
    b1.ws.drain();
    // DM succeeds because B1 is still open (B2 skipped)
    const dmPartial = await h.send(a1.ws, { type: "send", to: bUser.fpr, msg_id: "DM-SKIP-B2", blocks: ["live"] });
    expect(dmPartial[0]).toEqual({ type: "sent_ack", msg_id: "DM-SKIP-B2", to: bUser.fpr, queued: false });
    expect(b1.ws.drain().some((f) => f.type === "message" && f.msg_id === "DM-SKIP-B2")).toBe(true);
    // Group succeeds too
    const grpCreate = await h.send(a1.ws, { type: "group_create", name: "容错群", members: [bUser.fpr, cUser.fpr] });
    const gid = String(grpCreate.find((f) => f.type === "group_state")!.group_id);
    c1.ws.drain();
    const grpPartial = await h.send(a1.ws, { type: "send", to: gid, msg_id: "GRP-SKIP-B2", blocks: ["g"] });
    expect(grpPartial[0]).toEqual({ type: "sent_ack", msg_id: "GRP-SKIP-B2", to: gid, queued: false });
    expect(b1.ws.drain().some((f) => f.type === "message" && f.msg_id === "GRP-SKIP-B2")).toBe(true);
    expect(c1.ws.drain().some((f) => f.type === "message" && f.msg_id === "GRP-SKIP-B2")).toBe(true);
    // Now fill B1 as well -> ALL of Bob's devices are full -> group rolls back atomically (Charlie receives nothing)
    b1.ws.close();
    for (let i = 0; i < 8; i += 1) {
      await h.send(a1.ws, { type: "send", to: bUser.fpr, msg_id: `FILL-B1-${i}`, blocks: ["f"] });
    }
    // Wait: DM-SKIP-B2 and GRP-SKIP-B2 were already in B1's queue (un-ACKed!), so B1 hits 10 after 8 inserts
    c1.ws.drain();
    const grpAllFull = await h.send(a1.ws, { type: "send", to: gid, msg_id: "GRP-ALL-FULL", blocks: ["x"] });
    expect(grpAllFull[0]).toMatchObject({ type: "error", code: "queue_full", op: "send", msg_id: "GRP-ALL-FULL" });
    expect(c1.ws.drain().some((f) => f.msg_id === "GRP-ALL-FULL")).toBe(false);

    // Broadcast sync_send skips full sibling when another sibling has room; explicit target_device_id rejects full
    // Use a fresh A1 socket so the 30/s per-socket rate limit from earlier queue fills isn't tripped
    const a1Sync = await login(aUser, "a_r1_dev_001");
    const a3 = await login(aUser, "a_r1_dev_004");
    a2New.ws.close();
    a3.ws.close();
    for (let i = 0; i < 10; i += 1) {
      await h.send(a1Sync.ws, {
        type: "sync_send",
        msg_id: `FILL-A2-${i}`,
        target_device_id: "a_r1_dev_003",
        blocks: ["s"],
      });
    }
    const explicitFull = await h.send(a1Sync.ws, {
      type: "sync_send",
      msg_id: "SYNC-EXP-FULL",
      target_device_id: "a_r1_dev_003",
      blocks: ["s"],
    });
    expect(explicitFull[0]).toMatchObject({ type: "error", code: "queue_full", op: "sync_send", msg_id: "SYNC-EXP-FULL" });
    const broadcastPartial = await h.send(a1Sync.ws, { type: "sync_send", msg_id: "SYNC-BC-OK", blocks: ["s"] });
    expect(broadcastPartial[0]).toEqual({ type: "sync_ack", msg_id: "SYNC-BC-OK", delivered: 0, queued: 1 });

    // [P2-01] register hitting too_many_devices MUST NOT consume nonce
    for (let i = 3; i <= 16; i += 1) {
      const r = await login(aUser, `a_r1_cap_${String(i).padStart(3, "0")}`);
      r.ws.close();
    }
    const regCapSock = await h.openSocket();
    const regCapSig = await signDetachedB64(aUser.priv, authPayload("pigeon-register", aUser.fpr, String(regCapSock.hello.nonce)));
    const regCapRes = await h.send(regCapSock.ws, {
      type: "register",
      fingerprint: aUser.fpr,
      public_key: aUser.pub,
      sig_b64: regCapSig,
      secret: "r1-sec",
      device_id: "a_r1_cap_017",
    });
    expect(regCapRes[0]).toMatchObject({ type: "error", code: "too_many_devices", op: "register" });
    const nonceRow = h.sql
      .exec<{ nonce: string }>("SELECT nonce FROM nonces WHERE nonce = ?", String(regCapSock.hello.nonce))
      .toArray();
    expect(nonceRow).toHaveLength(1);

    // [P2-02] Unauthed device_list / device_rename / device_revoke preserve req_id on error
    const unauth = await h.openSocket();
    const e1 = await h.send(unauth.ws, { type: "device_list", req_id: "unauth-dl" });
    expect(e1[0]).toMatchObject({ type: "error", code: "not_authed", op: "device_list", req_id: "unauth-dl" });
    const e2 = await h.send(unauth.ws, { type: "device_rename", req_id: "unauth-dr", device_name: "X" });
    expect(e2[0]).toMatchObject({ type: "error", code: "not_authed", op: "device_rename", req_id: "unauth-dr" });
    const e3 = await h.send(unauth.ws, { type: "device_revoke", req_id: "unauth-rv", device_id: "a_r1_dev_001" });
    expect(e3[0]).toMatchObject({ type: "error", code: "not_authed", op: "device_revoke", req_id: "unauth-rv" });
  });

  it("P1-05 / P2-01 / P2-02: monotonic BundleV2, atomic auth commit rollback, and strict null/empty device targeting", async () => {
    const h = createHarness({ RELAY_SECRET: "r2-sec", QUEUE_MAX: "20" });
    const uA = await makeUser("mono-alice");
    const uB = await makeUser("mono-bob");
    const anchor = makeBundleAnchorKeys();
    const otherAnchor = makeBundleAnchorKeys();
    const b1 = await makeSignedBundle(uA, undefined, { gen: 1, anchor });
    const b2 = await makeSignedBundle(uA, undefined, { gen: 2, anchor });
    const b2Conflict = await makeSignedBundle(uA, undefined, { gen: 2, anchor });
    const bOther = await makeSignedBundle(uA, undefined, { gen: 3, anchor: otherAnchor });
    const b2Info = await validateBundle(b2, uA.fpr);

    // 1) P1-05: register gen 1 -> update_bundle gen 2
    const a1 = await h.openSocket();
    const regA1 = await h.send(a1.ws, {
      type: "register",
      fingerprint: uA.fpr,
      public_key: uA.pub,
      bundle: b1,
      sig_b64: await signDetachedB64(uA.priv, authPayload("pigeon-register", uA.fpr, String(a1.hello.nonce))),
      secret: "r2-sec",
      device_id: "mono_dev_001",
      device_name: "Dev1",
    });
    const b1Info = await validateBundle(b1, uA.fpr);
    expect(regA1[0]).toMatchObject({ type: "register_ok", bundle_gen: 1, bundle_hash: b1Info.hash });

    // R2-P0-01: re-sign identical gen-1 keys after 1.1s (different pgpSig/sigs bytes) -> fresh signed auth MUST succeed & retain stored hash!
    await new Promise((r) => setTimeout(r, 1100));
    const b1Parsed = JSON.parse(b1) as Record<string, unknown>;
    const b1Resigned = await makeSignedBundle(
      uA,
      {
        edPk: b1Parsed.edPk,
        mldsaPk: b1Parsed.mldsaPk,
        kemPk: b1Parsed.kemPk,
        xPk: b1Parsed.xPk,
        pqFpr: b1Parsed.pqFpr,
        pqAnchor: b1Parsed.pqAnchor,
      },
      { gen: 1, anchor },
    );
    const b1ResignedInfo = await validateBundle(b1Resigned, uA.fpr);
    expect(b1ResignedInfo.hash).not.toBe(b1Info.hash);
    const aResign = await h.openSocket();
    const authResign = await h.send(aResign.ws, {
      type: "auth",
      fingerprint: uA.fpr,
      sig_b64: await signDetachedB64(uA.priv, authPayload("pigeon-auth", uA.fpr, String(aResign.hello.nonce))),
      bundle: b1Resigned,
      device_id: "mono_dev_resign",
    });
    expect(authResign[0]).toMatchObject({ type: "auth_ok", bundle_gen: 1, bundle_hash: b1Info.hash });
    aResign.ws.close();
    a1.ws.drain();

    // Explicit update_bundle with equivalent re-signed gen-1 bundle succeeds
    const upd1Resign = await h.send(a1.ws, { type: "update_bundle", bundle: b1Resigned });
    expect(upd1Resign[0]).toEqual({ type: "bundle_ok", generation: 1, hash: b1ResignedInfo.hash });

    // Cross-platform armor formatting (openpgp.js 60-col vs rPGP 64-col + headers) of identical key MUST NOT false-conflict!
    const rewrapArmor = (armored: string, width: number, header?: string): string => {
      const lines = armored.replace(/\r\n/g, "\n").trim().split("\n");
      const begin = lines[0];
      const end = lines[lines.length - 1];
      let idx = 1;
      while (idx < lines.length - 1 && lines[idx].trim() !== "") idx += 1;
      idx += 1;
      const bodyParts: string[] = [];
      let crc = "";
      for (; idx < lines.length - 1; idx += 1) {
        const l = lines[idx].trim();
        if (l.startsWith("=")) {
          crc = l;
          break;
        }
        bodyParts.push(l);
      }
      const joined = bodyParts.join("");
      const wrapped: string[] = [];
      for (let i = 0; i < joined.length; i += width) wrapped.push(joined.slice(i, i + width));
      return [begin, ...(header ? [header] : []), "", ...wrapped, ...(crc ? [crc] : []), end].join("\n");
    };
    const rewrapped64Pub = rewrapArmor(uA.pub, 64, "Comment: rPGP-iOS-rearmor");
    expect(rewrapped64Pub).not.toBe(uA.pub.trim());
    const b1CrossArmor = await makeSignedBundle(
      uA,
      {
        pgp: rewrapped64Pub,
        edPk: b1Parsed.edPk,
        mldsaPk: b1Parsed.mldsaPk,
        kemPk: b1Parsed.kemPk,
        xPk: b1Parsed.xPk,
        pqFpr: b1Parsed.pqFpr,
        pqAnchor: b1Parsed.pqAnchor,
      },
      { gen: 1, anchor },
    );
    const aCrossArmor = await h.openSocket();
    const authCrossArmor = await h.send(aCrossArmor.ws, {
      type: "auth",
      fingerprint: uA.fpr,
      sig_b64: await signDetachedB64(uA.priv, authPayload("pigeon-auth", uA.fpr, String(aCrossArmor.hello.nonce))),
      bundle: b1CrossArmor,
      device_id: "mono_dev_ios_rearmor",
    });
    expect(authCrossArmor[0]).toMatchObject({ type: "auth_ok", bundle_gen: 1, bundle_hash: b1ResignedInfo.hash });
    aCrossArmor.ws.close();
    a1.ws.drain();

    // True same-gen conflicting key material (different kemPk/xPk) STILL rejected on both auth & update_bundle
    const b1TrueConflict = await makeSignedBundle(uA, undefined, { gen: 1, anchor });
    const upd1Conflict = await h.send(a1.ws, { type: "update_bundle", bundle: b1TrueConflict });
    expect(upd1Conflict[0]).toMatchObject({ type: "error", code: "bad_bundle", op: "update_bundle" });
    const aConflict = await h.openSocket();
    const auth1Conflict = await h.send(aConflict.ws, {
      type: "auth",
      fingerprint: uA.fpr,
      sig_b64: await signDetachedB64(uA.priv, authPayload("pigeon-auth", uA.fpr, String(aConflict.hello.nonce))),
      bundle: b1TrueConflict,
      device_id: "mono_dev_c1",
    });
    expect(auth1Conflict[0]).toMatchObject({ type: "error", code: "bad_bundle", op: "auth" });
    aConflict.ws.close();

    const upd2 = await h.send(a1.ws, { type: "update_bundle", bundle: b2 });
    expect(upd2[0]).toEqual({ type: "bundle_ok", generation: 2, hash: b2Info.hash });

    // Reject lower gen, conflicting same-gen hash, and different PQ anchor on update_bundle
    for (const bad of [b1, b2Conflict, bOther]) {
      const r = await h.send(a1.ws, { type: "update_bundle", bundle: bad });
      expect(r[0]).toMatchObject({ type: "error", code: "bad_bundle", op: "update_bundle" });
    }

    // Older backup sibling signs in with gen 1 -> auth succeeds, retains gen 2, returns bundle_gen=2 & b2 hash!
    const aOld = await h.openSocket();
    const authOld = await h.send(aOld.ws, {
      type: "auth",
      fingerprint: uA.fpr,
      sig_b64: await signDetachedB64(uA.priv, authPayload("pigeon-auth", uA.fpr, String(aOld.hello.nonce))),
      bundle: b1,
      device_id: "mono_dev_old",
      device_name: "OldBackup",
    });
    expect(authOld[0]).toMatchObject({ type: "auth_ok", bundle_gen: 2, bundle_hash: b2Info.hash });
    const oldToken = String(authOld[0].token);

    // Verify lookup STILL returns b2 (gen 2, NOT rolled back to gen 1)
    a1.ws.drain();
    const kl = await h.send(a1.ws, { type: "key_lookup", fingerprint: uA.fpr });
    expect(kl[0]).toMatchObject({ type: "key", fingerprint: uA.fpr, bundle: b2 });

    // Auth omitting bundle retains gen 2 and reports bundle_gen=2
    const aOmit = await h.openSocket();
    const authOmit = await h.send(aOmit.ws, {
      type: "auth",
      fingerprint: uA.fpr,
      sig_b64: await signDetachedB64(uA.priv, authPayload("pigeon-auth", uA.fpr, String(aOmit.hello.nonce))),
      device_id: "mono_dev_omt",
    });
    expect(authOmit[0]).toMatchObject({ type: "auth_ok", bundle_gen: 2, bundle_hash: b2Info.hash });

    // Resume returns stored bundle_gen=2 & bundle_hash
    aOld.ws.close();
    const aRes = await h.openSocket();
    const resOld = await h.send(aRes.ws, { type: "resume", token: oldToken, device_id: "mono_dev_old" });
    expect(resOld[0]).toMatchObject({ type: "auth_ok", bundle_gen: 2, bundle_hash: b2Info.hash });

    // R3-P1-01: higher-generation BundleV2 MUST preserve existing signed self-revocation on BOTH update_bundle AND fresh auth!
    const selfRevUnsigned = {
      v: 1,
      subject: uA.fpr,
      by: uA.fpr,
      at: 1_700_000_123_000,
      reason: "self_compromised",
    };
    const revPayload = new TextEncoder().encode(canonicalJson(selfRevUnsigned));
    const selfRev = {
      ...selfRevUnsigned,
      sigs: {
        ed: bytesToBase64(ed25519.sign(revPayload, anchor.edSk)),
        pq: bytesToBase64(ml_dsa65.sign(revPayload, anchor.dsa.secretKey)),
      },
    };
    const b2Parsed = JSON.parse(b2) as Record<string, unknown>;
    const b2WithRev = await makeSignedBundle(
      uA,
      {
        edPk: b2Parsed.edPk,
        mldsaPk: b2Parsed.mldsaPk,
        kemPk: b2Parsed.kemPk,
        xPk: b2Parsed.xPk,
        pqFpr: b2Parsed.pqFpr,
        pqAnchor: b2Parsed.pqAnchor,
        revocations: [selfRev],
      },
      { gen: 2, anchor },
    );
    // Auth with different PQ anchor or conflicting same-gen hash (while stored is gen 2) -> rejected bad_bundle
    for (const bad of [bOther, b2Conflict]) {
      const aBad = await h.openSocket();
      const resBad = await h.send(aBad.ws, {
        type: "auth",
        fingerprint: uA.fpr,
        sig_b64: await signDetachedB64(uA.priv, authPayload("pigeon-auth", uA.fpr, String(aBad.hello.nonce))),
        bundle: bad,
        device_id: "mono_dev_bad",
      });
      expect(resBad[0]).toMatchObject({ type: "error", code: "bad_bundle", op: "auth" });
      aBad.ws.close();
    }

    const b2WithRevInfo = await validateBundle(b2WithRev, uA.fpr);
    a1.ws.drain();
    const upd2Rev = await h.send(a1.ws, { type: "update_bundle", bundle: b2WithRev });
    expect(upd2Rev[0]).toEqual({ type: "bundle_ok", generation: 2, hash: b2WithRevInfo.hash });

    // Register fresh peer to verify key_lookup visibility (leave uB clean for P2-01 rollback check below)
    const uPeer = await makeUser("mono-peer-lookup");
    const bPeer = await h.openSocket();
    const regPeer = await h.send(bPeer.ws, {
      type: "register",
      fingerprint: uPeer.fpr,
      public_key: uPeer.pub,
      sig_b64: await signDetachedB64(uPeer.priv, authPayload("pigeon-register", uPeer.fpr, String(bPeer.hello.nonce))),
      secret: "r2-sec",
      device_id: "peer_b_rev_check",
    });
    expect(regPeer[0]).toMatchObject({ type: "register_ok" });

    // Gen 3 WITHOUT self-revocation -> MUST reject bad_bundle on BOTH update_bundle AND fresh auth!
    const b3NoRev = await makeSignedBundle(uA, { revocations: [] }, { gen: 3, anchor });
    a1.ws.drain();
    const upd3Drop = await h.send(a1.ws, { type: "update_bundle", bundle: b3NoRev });
    expect(upd3Drop[0]).toMatchObject({ type: "error", code: "bad_bundle", op: "update_bundle" });

    const aDropAuth = await h.openSocket();
    const auth3Drop = await h.send(aDropAuth.ws, {
      type: "auth",
      fingerprint: uA.fpr,
      sig_b64: await signDetachedB64(uA.priv, authPayload("pigeon-auth", uA.fpr, String(aDropAuth.hello.nonce))),
      bundle: b3NoRev,
      device_id: "mono_dev_drop_rev",
    });
    expect(auth3Drop[0]).toMatchObject({ type: "error", code: "bad_bundle", op: "auth" });
    aDropAuth.ws.close();

    // New peer lookup STILL sees gen 2 with the self-revocation intact!
    const klBefore = await h.send(bPeer.ws, { type: "key_lookup", fingerprint: uA.fpr });
    const klBeforeParsed = JSON.parse(String(klBefore[0].bundle)) as { gen: number; revocations: unknown[] };
    expect(klBeforeParsed.gen).toBe(2);
    expect(klBeforeParsed.revocations).toHaveLength(1);

    // Gen 3 PRESERVING self-revocation -> succeeds on update_bundle!
    const b3WithRev = await makeSignedBundle(uA, { revocations: [selfRev] }, { gen: 3, anchor });
    const b3WithRevInfo = await validateBundle(b3WithRev, uA.fpr);
    a1.ws.drain();
    const upd3Ok = await h.send(a1.ws, { type: "update_bundle", bundle: b3WithRev });
    expect(upd3Ok[0]).toEqual({ type: "bundle_ok", generation: 3, hash: b3WithRevInfo.hash });

    // Gen 4 PRESERVING self-revocation -> succeeds on fresh auth and new peer sees gen 4 + self-revocation!
    const b4WithRev = await makeSignedBundle(uA, { revocations: [selfRev] }, { gen: 4, anchor });
    const b4WithRevInfo = await validateBundle(b4WithRev, uA.fpr);
    const a4Auth = await h.openSocket();
    const auth4Ok = await h.send(a4Auth.ws, {
      type: "auth",
      fingerprint: uA.fpr,
      sig_b64: await signDetachedB64(uA.priv, authPayload("pigeon-auth", uA.fpr, String(a4Auth.hello.nonce))),
      bundle: b4WithRev,
      device_id: "mono_dev_gen4_rev",
    });
    expect(auth4Ok[0]).toMatchObject({ type: "auth_ok", bundle_gen: 4, bundle_hash: b4WithRevInfo.hash });
    a4Auth.ws.close();

    const klAfter = await h.send(bPeer.ws, { type: "key_lookup", fingerprint: uA.fpr });
    const klAfterParsed = JSON.parse(String(klAfter[0].bundle)) as { gen: number; revocations: Array<{ subject: string }> };
    expect(klAfterParsed.gen).toBe(4);
    expect(klAfterParsed.revocations).toHaveLength(1);
    expect(klAfterParsed.revocations[0].subject).toBe(uA.fpr);
    bPeer.ws.close();

    // 2) P2-02: explicit null / empty target_device_id & device_id rejected bad_frame with zero enqueue/rename
    a1.ws.drain();
    aOmit.ws.drain();
    aRes.ws.drain();
    const nullSync = await h.send(a1.ws, {
      type: "sync_send",
      msg_id: "CF-NULL-TGT",
      target_device_id: null,
      blocks: ["s"],
    });
    expect(nullSync[0]).toMatchObject({ type: "error", code: "bad_frame", op: "sync_send", msg_id: "CF-NULL-TGT" });
    const emptySync = await h.send(a1.ws, {
      type: "sync_send",
      msg_id: "CF-EMPTY-TGT",
      target_device_id: "",
      blocks: ["s"],
    });
    expect(emptySync[0]).toMatchObject({ type: "error", code: "bad_frame", op: "sync_send", msg_id: "CF-EMPTY-TGT" });
    expect(aOmit.ws.drain()).toEqual([]);
    expect(aRes.ws.drain()).toEqual([]);

    const nullRen = await h.send(a1.ws, {
      type: "device_rename",
      req_id: "cf-rn-null",
      device_id: null,
      device_name: "Bad",
    });
    expect(nullRen[0]).toMatchObject({ type: "error", code: "bad_frame", op: "device_rename", req_id: "cf-rn-null" });
    const emptyRen = await h.send(a1.ws, {
      type: "device_rename",
      req_id: "cf-rn-empty",
      device_id: "",
      device_name: "Bad2",
    });
    expect(emptyRen[0]).toMatchObject({ type: "error", code: "bad_frame", op: "device_rename", req_id: "cf-rn-empty" });
    const listAfterBadRen = await h.send(a1.ws, { type: "device_list", req_id: "cf-dl" });
    const d1 = (listAfterBadRen[0].devices as Array<Record<string, unknown>>).find((d) => d.device_id === "mono_dev_001");
    expect(d1?.device_name).toBe("Dev1");

    const nullRegDev = await h.openSocket();
    const eNullDev = await h.send(nullRegDev.ws, {
      type: "auth",
      fingerprint: uA.fpr,
      sig_b64: "AAAA",
      device_id: null,
    });
    expect(eNullDev[0]).toMatchObject({ type: "error", code: "bad_frame", op: "auth" });

    // 3) P2-01: injected SQLite session insert failure rolls back ENTIRE register / auth commit atomically
    h.sql.execRaw(
      "CREATE TRIGGER fail_cf_sessions BEFORE INSERT ON sessions BEGIN SELECT RAISE(ABORT, 'injected_cf_sess_err'); END;",
    );
    const bFailSock = await h.openSocket();
    const bFailRes = await h.send(bFailSock.ws, {
      type: "register",
      fingerprint: uB.fpr,
      public_key: uB.pub,
      sig_b64: await signDetachedB64(uB.priv, authPayload("pigeon-register", uB.fpr, String(bFailSock.hello.nonce))),
      secret: "r2-sec",
      discoverable: false,
      device_id: "bob_fail_001",
      device_name: "FailDev",
    });
    expect(bFailRes[0]).toMatchObject({ type: "error", code: "internal" });
    expect(h.sql.exec("SELECT * FROM accounts WHERE fingerprint = ?", uB.fpr).toArray()).toHaveLength(0);
    expect(h.sql.exec("SELECT * FROM devices WHERE fingerprint = ?", uB.fpr).toArray()).toHaveLength(0);
    expect(h.sql.exec("SELECT * FROM sessions WHERE fingerprint = ?", uB.fpr).toArray()).toHaveLength(0);
    // Nonce must ALSO have rolled back and remain usable!
    expect(h.sql.exec("SELECT * FROM nonces WHERE nonce = ?", String(bFailSock.hello.nonce)).toArray()).toHaveLength(1);

    // Drop trigger -> same socket & nonce now succeeds cleanly
    h.sql.execRaw("DROP TRIGGER fail_cf_sessions;");
    const bOkRes = await h.send(bFailSock.ws, {
      type: "register",
      fingerprint: uB.fpr,
      public_key: uB.pub,
      sig_b64: await signDetachedB64(uB.priv, authPayload("pigeon-register", uB.fpr, String(bFailSock.hello.nonce))),
      secret: "r2-sec",
      discoverable: true,
      device_id: "bob_fail_001",
      device_name: "OkDev",
    });
    expect(bOkRes[0]).toMatchObject({ type: "register_ok", device_id: "bob_fail_001", discoverable: true });

    // Re-enable trigger for auth failure rollback check
    h.sql.execRaw(
      "CREATE TRIGGER fail_cf_sessions BEFORE INSERT ON sessions BEGIN SELECT RAISE(ABORT, 'injected_cf_auth_err'); END;",
    );
    const bAuthFail = await h.openSocket();
    const bAuthFailRes = await h.send(bAuthFail.ws, {
      type: "auth",
      fingerprint: uB.fpr,
      sig_b64: await signDetachedB64(uB.priv, authPayload("pigeon-auth", uB.fpr, String(bAuthFail.hello.nonce))),
      discoverable: false,
      device_id: "bob_fail_002",
    });
    expect(bAuthFailRes[0]).toMatchObject({ type: "error", code: "internal" });
    expect(h.sql.exec("SELECT * FROM devices WHERE fingerprint = ?", uB.fpr).toArray()).toHaveLength(1);
    expect(h.sql.exec<{ discoverable: number }>("SELECT discoverable FROM accounts WHERE fingerprint = ?", uB.fpr).one().discoverable).toBe(1);
    h.sql.execRaw("DROP TRIGGER fail_cf_sessions;");
  });

  it("P1-01: client-bounded armored sync envelopes (Phase A text, history-req, max batch, 192 KiB image chunk) accepted by Workers Relay", async () => {
    const h = createHarness({ RELAY_SECRET: "p101-sec" });
    const uA = await makeUser("AliceP101");
    const s1 = await h.openSocket();
    const s2 = await h.openSocket();

    const r1 = await h.send(s1.ws, {
      type: "register",
      fingerprint: uA.fpr,
      public_key: uA.pub,
      sig_b64: await signDetachedB64(uA.priv, authPayload("pigeon-register", uA.fpr, String(s1.hello.nonce))),
      secret: "p101-sec",
      device_id: "cf_p101_001",
      device_name: "Dev1",
    });
    expect(r1[0]).toMatchObject({ type: "register_ok", device_id: "cf_p101_001" });

    const r2 = await h.send(s2.ws, {
      type: "auth",
      fingerprint: uA.fpr,
      sig_b64: await signDetachedB64(uA.priv, authPayload("pigeon-auth", uA.fpr, String(s2.hello.nonce))),
      device_id: "cf_p101_002",
      device_name: "Dev2",
    });
    expect(r2[0]).toMatchObject({ type: "auth_ok", device_id: "cf_p101_002" });
    s1.ws.drain();
    s2.ws.drain();

    const buildArmoredBlocks = (msgId: string, rawBytes: number): string[] => {
      const rawChunk = 5880;
      const total = Math.max(1, Math.ceil(rawBytes / rawChunk));
      const out: string[] = [];
      let rem = rawBytes;
      for (let idx = 1; idx <= total; idx += 1) {
        const take = Math.min(rem, rawChunk);
        rem -= take;
        const b64Len = Math.ceil(take / 3) * 4;
        const lines: string[] = [];
        for (let off = 0; off < b64Len; off += 64) {
          lines.push("A".repeat(Math.min(64, b64Len - off)));
        }
        const block = `-----BEGIN PIGEON MSG ${msgId} ${idx}/${total} CRC32=deadbeef-----\n${lines.join("\n")}\n-----END PIGEON MSG-----`;
        expect(new TextEncoder().encode(block).byteLength).toBeLessThanOrEqual(8192);
        out.push(block);
      }
      expect(out.length).toBeLessThanOrEqual(128);
      return out;
    };

    const fixtures: Array<[string, number]> = [
      ["PHASEA01", 14_500],
      ["HISTREQ1", 14_800],
      ["MAXBAT01", 270_000],
      ["IMGCHK01", 268_000],
    ];
    for (const [msgId, rawBytes] of fixtures) {
      const blocks = buildArmoredBlocks(msgId, rawBytes);
      const res = await h.send(s1.ws, {
        type: "sync_send",
        msg_id: msgId,
        target_device_id: "cf_p101_002",
        blocks,
      });
      expect(res[0]).toMatchObject({ type: "sync_ack", msg_id: msgId, delivered: 1, queued: 0 });
      const delivered = s2.ws.drain().find((f) => f.type === "sync_message");
      expect(delivered).toMatchObject({ type: "sync_message", msg_id: msgId });
      expect((delivered!.blocks as string[]).length).toBe(blocks.length);
      await h.send(s2.ws, { type: "ack", ids: [delivered!.queue_id] });
    }
  });

  it("propagates integer millisecond created_at on both offline flushQueue and live delivery message frames", async () => {
    const h = createHarness({ RELAY_SECRET: "ts-sec" });
    const alice = await makeUser("AliceTs");
    const bob = await makeUser("BobTs");

    const sAlice = await h.openSocket();
    const rAlice = await h.send(sAlice.ws, {
      type: "register",
      fingerprint: alice.fpr,
      public_key: alice.pub,
      sig_b64: await signDetachedB64(alice.priv, authPayload("pigeon-register", alice.fpr, String(sAlice.hello.nonce))),
      secret: "ts-sec",
      device_id: "cf_ts_alice_01",
      device_name: "AliceDev",
    });
    expect(rAlice[0]).toMatchObject({ type: "register_ok" });

    const sBob1 = await h.openSocket();
    const rBob1 = await h.send(sBob1.ws, {
      type: "register",
      fingerprint: bob.fpr,
      public_key: bob.pub,
      sig_b64: await signDetachedB64(bob.priv, authPayload("pigeon-register", bob.fpr, String(sBob1.hello.nonce))),
      secret: "ts-sec",
      device_id: "cf_ts_bob_01",
      device_name: "BobDev",
    });
    expect(rBob1[0]).toMatchObject({ type: "register_ok" });
    const bobToken = String(rBob1[0].token);
    sBob1.ws.close();

    const beforeQueued = Date.now();
    const sendQueuedRes = await h.send(sAlice.ws, {
      type: "send",
      to: bob.fpr,
      msg_id: "CF_Q_TS_1",
      blocks: ["blk-queued"],
    });
    const afterQueued = Date.now();
    expect(sendQueuedRes[0]).toMatchObject({ type: "sent_ack", msg_id: "CF_Q_TS_1", queued: true });

    const sBob2 = await h.openSocket();
    const resumeFrames = await h.send(sBob2.ws, {
      type: "resume",
      token: bobToken,
      device_id: "cf_ts_bob_01",
    });
    const flushedMsg = resumeFrames.find((f) => f.type === "message" && f.msg_id === "CF_Q_TS_1");
    expect(flushedMsg).toBeDefined();
    expect(typeof flushedMsg!.created_at).toBe("number");
    expect(Number.isSafeInteger(flushedMsg!.created_at)).toBe(true);
    expect(Number(flushedMsg!.created_at)).toBeGreaterThanOrEqual(beforeQueued);
    expect(Number(flushedMsg!.created_at)).toBeLessThanOrEqual(afterQueued);

    await h.send(sBob2.ws, { type: "ack", ids: [flushedMsg!.queue_id] });
    sBob2.ws.drain();
    sAlice.ws.drain();

    const beforeLive = Date.now();
    const sendLiveRes = await h.send(sAlice.ws, {
      type: "send",
      to: bob.fpr,
      msg_id: "CF_L_TS_2",
      blocks: ["blk-live"],
    });
    const afterLive = Date.now();
    expect(sendLiveRes[0]).toMatchObject({ type: "sent_ack", msg_id: "CF_L_TS_2", queued: false });

    const liveFrames = sBob2.ws.drain();
    const liveMsg = liveFrames.find((f) => f.type === "message" && f.msg_id === "CF_L_TS_2");
    expect(liveMsg).toBeDefined();
    expect(typeof liveMsg!.created_at).toBe("number");
    expect(Number.isSafeInteger(liveMsg!.created_at)).toBe(true);
    expect(Number(liveMsg!.created_at)).toBeGreaterThanOrEqual(beforeLive);
    expect(Number(liveMsg!.created_at)).toBeLessThanOrEqual(afterLive);
  });

  it("supports >36 large file chunks (~20 MiB) under default queue limits and echoes op/msg_id on send rate_limited", async () => {
    const defaultCfg = parseRelayConfig({ RELAY_SECRET: "bigfile-sec" });
    expect(defaultCfg.queueMax).toBe(2000);
    expect(defaultCfg.maxQueueBytesPerRecipient).toBe(64 * 1024 * 1024);

    const h = createHarness({ RELAY_SECRET: "bigfile-sec" });
    const sAlice = await h.openSocket();
    await h.send(sAlice.ws, {
      type: "register",
      fingerprint: alice.fpr,
      public_key: alice.pub,
      sig_b64: await signDetachedB64(alice.priv, authPayload("pigeon-register", alice.fpr, String(sAlice.hello.nonce))),
      secret: "bigfile-sec",
      device_id: "cf_big_alice_01",
    });

    const sBob = await h.openSocket();
    await h.send(sBob.ws, {
      type: "register",
      fingerprint: bob.fpr,
      public_key: bob.pub,
      sig_b64: await signDetachedB64(bob.priv, authPayload("pigeon-register", bob.fpr, String(sBob.hello.nonce))),
      secret: "bigfile-sec",
      device_id: "cf_big_bob_01",
    });
    // Bob 离线：模拟 40 片每片 ~512 KB（约 20.5 MB > 旧 16 MiB 上限）全部成功入队
    sBob.ws.close();
    h.sockets.delete(sBob.ws);

    const chunkBlocks = Array.from({ length: 64 }, () => "X".repeat(8000));
    let clockMs = 1_850_000_000_000;
    const nowSpy = vi.spyOn(Date, "now").mockImplementation(() => clockMs);
    try {
      for (let i = 0; i < 40; i++) {
        // 每片推进 60ms，贴近客户端节流并避开 30fps 突发限速
        clockMs += 60;
        const res = await h.send(sAlice.ws, {
          type: "send",
          to: bob.fpr,
          msg_id: `BIG_CHUNK_${i}`,
          blocks: chunkBlocks,
        });
        expect(res[0]).toMatchObject({ type: "sent_ack", msg_id: `BIG_CHUNK_${i}`, queued: true });
      }

      // 同一秒内突发超过 30 帧 send 触发 rate_limited 时，必须回显 op:"send" 与 msg_id 供客户端退避重试
      clockMs += 2000;
      let rateErr: Record<string, unknown> | undefined;
      for (let i = 0; i < 35; i++) {
        const res = await h.send(sAlice.ws, {
          type: "send",
          to: bob.fpr,
          msg_id: `RL_SEND_${i}`,
          blocks: ["tiny"],
        });
        if (res[0]?.code === "rate_limited") {
          rateErr = res[0];
          break;
        }
      }
      expect(rateErr).toMatchObject({ type: "error", code: "rate_limited", op: "send" });
      expect(typeof rateErr?.msg_id).toBe("string");
      expect(String(rateErr?.msg_id)).toMatch(/^RL_SEND_\d+$/);
    } finally {
      nowSpy.mockRestore();
    }
  });

  it("supports v6 push_url/push_kind/last_push_at migration, strict SSRF rejection, 15s cooldown, zero-plaintext wakeup, and revoke clearing", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockResolvedValue(new Response("ok", { status: 200 }));
    try {
      // 1. v5 -> v6 idempotent schema migration preserves existing device rows
      const migSql = createSqliteAdapter();
      migrateRelaySchema(migSql);
      const cols = migSql.exec<{ name: string }>("PRAGMA table_info(devices)").toArray().map((c) => c.name);
      expect(cols).toContain("push_url");
      expect(cols).toContain("push_kind");
      expect(cols).toContain("last_push_at");
      // Second migration run is idempotent
      migrateRelaySchema(migSql);

      const h = createHarness({ RELAY_SECRET: "push-sec" });
      const healthRes = await h.relay.fetch(new Request("https://relay.example/health"));
      const healthJson = await healthRes.json() as Record<string, unknown>;
      expect(healthJson.push_wakeup_enabled).toBe(true);

      // Unbound legacy session rejects set_push_webhook with device_required
      const legacyUser = await makeUser("legacy");
      const sLegacy = await h.openSocket();
      await h.send(sLegacy.ws, {
        type: "register",
        fingerprint: legacyUser.fpr,
        public_key: legacyUser.pub,
        sig_b64: await signDetachedB64(legacyUser.priv, authPayload("pigeon-register", legacyUser.fpr, String(sLegacy.hello.nonce))),
        secret: "push-sec",
      });
      const legacyErr = await h.send(sLegacy.ws, {
        type: "set_push_webhook",
        req_id: "p_legacy",
        url: "https://api.day.app/validkey",
        kind: "bark",
      });
      expect(legacyErr[0]).toMatchObject({ type: "error", code: "device_required", op: "set_push_webhook", req_id: "p_legacy" });

      const sAlice = await h.openSocket();
      const regAlice = await h.send(sAlice.ws, {
        type: "register",
        fingerprint: alice.fpr,
        public_key: alice.pub,
        sig_b64: await signDetachedB64(alice.priv, authPayload("pigeon-register", alice.fpr, String(sAlice.hello.nonce))),
        secret: "push-sec",
        device_id: "cf_push_alice_01",
      });
      expect(regAlice[0]).toMatchObject({ type: "register_ok", push_wakeup_enabled: true, push_enabled: false });

      const sBob = await h.openSocket();
      await h.send(sBob.ws, {
        type: "register",
        fingerprint: bob.fpr,
        public_key: bob.pub,
        sig_b64: await signDetachedB64(bob.priv, authPayload("pigeon-register", bob.fpr, String(sBob.hello.nonce))),
        secret: "push-sec",
        device_id: "cf_push_bob_01",
      });

      // Strict SSRF rejection matrix
      const badUrls = [
        "http://api.day.app/insecure",
        "https://user:pass@api.day.app/key",
        "https://localhost/hook",
        "https://sub.localhost/hook",
        "https://device.local/hook",
        "https://meta.internal/hook",
        "https://127.0.0.1/hook",
        "https://10.0.0.5/hook",
        "https://100.64.0.1/hook",
        "https://169.254.169.254/latest/meta-data",
        "https://172.16.0.1/hook",
        "https://192.168.1.10/hook",
        "https://224.0.0.1/hook",
        "https://2130706433/hook",
        "https://[::1]/hook",
        "https://[fc00::1]/hook",
        "https://[fe80::1]/hook",
        "https://[::ffff:127.0.0.1]/hook",
        "https://[::ffff:7f00:1]/hook",
        "https://[64:ff9b::127.0.0.1]/hook",
        "https://[64:ff9b:1::10.0.0.1]/hook",
        "https://[2002:7f00:1::]/hook",
        "https://[2001:0::1]/hook",
        "https://[2001:db8::1]/hook",
        "https://[fec0::1]/hook",
        "https://[100::1]/hook",
        "https://198.18.0.1/hook",
        "https://192.0.2.1/hook",
        "https://localhost./hook",
        `https://api.day.app/${"a".repeat(512)}`,
      ];
      for (const url of badUrls) {
        expect(validatePushWebhookUrl(url).ok, url).toBe(false);
      }
      for (const url of [
        "http://api.day.app/insecure",
        "https://127.0.0.1/hook",
        "https://169.254.169.254/latest/meta-data",
        "https://[64:ff9b::127.0.0.1]/hook",
        "https://[2002:7f00:1::]/hook",
        `https://api.day.app/${"a".repeat(512)}`,
      ]) {
        const res = await h.send(sBob.ws, {
          type: "set_push_webhook",
          req_id: "bad_url",
          url,
          kind: "bark",
        });
        expect(res[0], url).toMatchObject({ type: "error", code: "bad_push_url", op: "set_push_webhook", req_id: "bad_url" });
      }

      // Valid UnifiedPush registration & acceptance
      const setUp = await h.send(sBob.ws, {
        type: "set_push_webhook",
        req_id: "ok_up",
        url: "https://up.example.org/UP?token=abc",
        kind: "unifiedpush",
      });
      expect(setUp[0]).toMatchObject({ type: "push_webhook_ok", req_id: "ok_up", enabled: true, kind: "unifiedpush" });

      // Valid Bark webhook registration
      const setOk = await h.send(sBob.ws, {
        type: "set_push_webhook",
        req_id: "ok_bark",
        url: "https://api.day.app/test-key",
        kind: "bark",
      });
      expect(setOk[0]).toMatchObject({ type: "push_webhook_ok", req_id: "ok_bark", enabled: true, kind: "bark" });

      // Online delivery must NOT trigger wakeup push
      await h.send(sAlice.ws, { type: "send", to: bob.fpr, msg_id: "PUSH_ONLINE", blocks: ["secret-cipher-online"] });
      expect(fetchSpy).not.toHaveBeenCalled();

      // Sync frame to offline sibling device must NOT trigger wakeup push
      const sBob2 = await h.openSocket();
      await h.send(sBob2.ws, {
        type: "auth",
        fingerprint: bob.fpr,
        sig_b64: await signDetachedB64(bob.priv, authPayload("pigeon-auth", bob.fpr, String(sBob2.hello.nonce))),
        device_id: "cf_push_bob_02",
      });
      await h.send(sBob.ws, {
        type: "set_push_webhook",
        req_id: "ok_ntfy",
        url: "https://ntfy.example/topic",
        kind: "ntfy",
      });
      sBob.ws.close();
      h.sockets.delete(sBob.ws);

      await h.send(sBob2.ws, {
        type: "sync_send",
        msg_id: "PUSH_SYNC_NO",
        blocks: ["sync-secret"],
        target_device_id: "cf_push_bob_01",
      });
      expect(fetchSpy).not.toHaveBeenCalled();

      // Offline real "msg" triggers strictly zero-plaintext wakeup + 15s atomic cooldown
      let clockMs = 1_900_000_000_000;
      const nowSpy = vi.spyOn(Date, "now").mockImplementation(() => clockMs);
      try {
        await h.send(sAlice.ws, { type: "send", to: bob.fpr, msg_id: "PUSH_OFF_1", blocks: ["TOP_SECRET_CIPHER_1"] });
        await h.send(sAlice.ws, { type: "send", to: bob.fpr, msg_id: "PUSH_OFF_2", blocks: ["TOP_SECRET_CIPHER_2"] });
        await new Promise((r) => setTimeout(r, 10));
        expect(fetchSpy).toHaveBeenCalledTimes(1);
        const [calledUrl, init] = fetchSpy.mock.calls[0];
        expect(calledUrl).toBe("https://ntfy.example/topic");
        expect(init?.redirect).toBe("error");
        const bodyStr = String(init?.body ?? "");
        expect(bodyStr).toBe("你有一条新的加密消息");
        expect(bodyStr).not.toContain(alice.fpr);
        expect(bodyStr).not.toContain("PUSH_OFF_1");
        expect(bodyStr).not.toContain("TOP_SECRET_CIPHER_1");

        // After 15s cooldown passes, duplicate retry of already-queued msg_id must NOT fire wakeup
        clockMs += 15_001;
        await h.send(sAlice.ws, { type: "send", to: bob.fpr, msg_id: "PUSH_OFF_1", blocks: ["TOP_SECRET_CIPHER_1"] });
        await new Promise((r) => setTimeout(r, 10));
        expect(fetchSpy).toHaveBeenCalledTimes(1);

        // Fresh offline msg after 15s cooldown fires again
        await h.send(sAlice.ws, { type: "send", to: bob.fpr, msg_id: "PUSH_OFF_3", blocks: ["TOP_SECRET_CIPHER_3"] });
        await new Promise((r) => setTimeout(r, 10));
        expect(fetchSpy).toHaveBeenCalledTimes(2);
      } finally {
        nowSpy.mockRestore();
      }

      // device_revoke removes device & push config completely
      sBob2.ws.drain();
      const revRes = await h.send(sBob2.ws, {
        type: "device_revoke",
        req_id: "rev_bob1",
        device_id: "cf_push_bob_01",
      });
      const devOk = revRes.find((f) => f.type === "device_ok");
      expect(devOk).toMatchObject({ type: "device_ok", op: "device_revoke", device_id: "cf_push_bob_01" });
      expect(h.sql.exec("SELECT push_url FROM devices WHERE device_id = 'cf_push_bob_01'").toArray()).toHaveLength(0);
    } finally {
      fetchSpy.mockRestore();
    }
  });

  it("supports optional R2 encrypted blob bypass (Bearer auth, size/TTL/expiry enforcement) and queue_stats watermark", async () => {
    const bucketMap = new Map<string, Uint8Array>();
    const mockR2 = {
      async put(key: string, value: ArrayBuffer | ArrayBufferView | ReadableStream<Uint8Array> | string) {
        if (value instanceof Uint8Array) bucketMap.set(key, new Uint8Array(value));
        else if (value instanceof ArrayBuffer) bucketMap.set(key, new Uint8Array(value));
        else if (ArrayBuffer.isView(value)) bucketMap.set(key, new Uint8Array(value.buffer, value.byteOffset, value.byteLength));
        else if (typeof value === "string") bucketMap.set(key, new TextEncoder().encode(value));
      },
      async get(key: string) {
        const bytes = bucketMap.get(key);
        if (!bytes) return null;
        return {
          body: null,
          async arrayBuffer() {
            return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer;
          },
        };
      },
      async delete(key: string | string[]) {
        for (const k of Array.isArray(key) ? key : [key]) bucketMap.delete(k);
      },
    };

    const h = createHarness({
      RELAY_SECRET: "blob-sec",
      BLOB_MAX_BYTES: "65536",
      BLOB_TTL_SECS: "300",
      BLOBS: mockR2,
    });

    const health = (await (await h.relay.fetch(new Request("https://relay.example/health"))).json()) as Record<string, unknown>;
    expect(health.blob_bypass_enabled).toBe(true);
    expect(health.blob_max_bytes).toBe(65536);

    // Unauthenticated POST /blobs is strictly rejected (401)
    const unauth = await h.relay.fetch(new Request("https://relay.example/blobs", { method: "POST", body: new Uint8Array([1, 2, 3]) }));
    expect(unauth.status).toBe(401);

    const sAlice = await h.openSocket();
    const regA = await h.send(sAlice.ws, {
      type: "register",
      fingerprint: alice.fpr,
      public_key: alice.pub,
      sig_b64: await signDetachedB64(alice.priv, authPayload("pigeon-register", alice.fpr, String(sAlice.hello.nonce))),
      secret: "blob-sec",
      device_id: "cf_blob_alice_01",
    });
    expect(regA[0]).toMatchObject({
      type: "register_ok",
      blob_bypass_enabled: true,
      blob_max_bytes: 65536,
      queue_stats: { count: 0, max_count: 2000, bytes: 0 },
    });
    const aliceToken = String(regA[0].token);

    const sBob = await h.openSocket();
    const regB = await h.send(sBob.ws, {
      type: "register",
      fingerprint: bob.fpr,
      public_key: bob.pub,
      sig_b64: await signDetachedB64(bob.priv, authPayload("pigeon-register", bob.fpr, String(sBob.hello.nonce))),
      secret: "blob-sec",
      device_id: "cf_blob_bob_01",
    });
    const bobToken = String(regB[0].token);

    // Oversize upload (> 65536 B) rejected with 413
    const tooBig = await h.relay.fetch(
      new Request("https://relay.example/blobs", {
        method: "POST",
        headers: { Authorization: `Bearer ${aliceToken}` },
        body: new Uint8Array(70_000),
      }),
    );
    expect(tooBig.status).toBe(413);

    // Valid ciphertext upload -> 201 with blob_id & sha256
    const cipherBytes = new Uint8Array([0x50, 0x47, 0x42, 0x31, 9, 8, 7, 6, 5, 4]);
    const upRes = await h.relay.fetch(
      new Request("https://relay.example/blobs", {
        method: "POST",
        headers: { Authorization: `Bearer ${aliceToken}`, "Content-Type": "application/octet-stream" },
        body: cipherBytes,
      }),
    );
    expect(upRes.status).toBe(201);
    const upJson = (await upRes.json()) as { blob_id: string; size: number; sha256: string; expires_at: number };
    expect(upJson.blob_id).toMatch(/^[0-9a-f]{32}$/);
    expect(upJson.size).toBe(cipherBytes.byteLength);
    expect(upJson.sha256).toMatch(/^[0-9a-f]{64}$/);
    expect(bucketMap.has(`blobs/${upJson.blob_id}`)).toBe(true);

    // Bob downloads with his Bearer token -> 200 exact bytes + X-Pigeon-Blob-Sha256
    const dlRes = await h.relay.fetch(
      new Request(`https://relay.example/blobs/${upJson.blob_id}`, {
        method: "GET",
        headers: { Authorization: `Bearer ${bobToken}` },
      }),
    );
    expect(dlRes.status).toBe(200);
    expect(dlRes.headers.get("X-Pigeon-Blob-Sha256")).toBe(upJson.sha256);
    expect(new Uint8Array(await dlRes.arrayBuffer())).toEqual(cipherBytes);

    // Path traversal / malformed blob ID rejected with 400
    const badIdRes = await h.relay.fetch(
      new Request("https://relay.example/blobs/not-a-valid-id", {
        method: "GET",
        headers: { Authorization: `Bearer ${bobToken}` },
      }),
    );
    expect(badIdRes.status).toBe(400);

    // Queue stats WS frame reports real queued count & bytes for offline recipient
    sBob.ws.close();
    h.sockets.delete(sBob.ws);
    await h.send(sAlice.ws, { type: "send", to: bob.fpr, msg_id: "QS_MSG_1", blocks: ["block_payload_12345"] });

    const sBob2 = await h.openSocket();
    await h.send(sBob2.ws, {
      type: "resume",
      token: bobToken,
      device_id: "cf_blob_bob_01",
    });
    const qsRes = await h.send(sBob2.ws, { type: "queue_stats", req_id: "qs_1" });
    const qsOk = qsRes.find((f) => f.type === "queue_stats_ok");
    expect(qsOk).toMatchObject({
      type: "queue_stats_ok",
      req_id: "qs_1",
      count: 1,
      max_count: 2000,
      blob_bypass_enabled: true,
      blob_max_bytes: 65536,
    });
    expect(Number(qsOk?.bytes)).toBeGreaterThan(0);

    // Alarm purges expired blobs from BOTH R2 and SQLite
    const nowSpy = vi.spyOn(Date, "now").mockReturnValue(upJson.expires_at + 1000);
    try {
      await h.relay.alarm();
      expect(bucketMap.has(`blobs/${upJson.blob_id}`)).toBe(false);
      const afterExp = await h.relay.fetch(
        new Request(`https://relay.example/blobs/${upJson.blob_id}`, {
          method: "GET",
          headers: { Authorization: `Bearer ${bobToken}` },
        }),
      );
      expect(afterExp.status).toBe(404);
    } finally {
      nowSpy.mockRestore();
    }
  });

  it("enforces global BLOB_MAX_TOTAL_BYTES, uses single batch R2 delete without orphaning on failure, and clears UnifiedPush on 404/410", async () => {
    const bucketMap = new Map<string, Uint8Array>();
    let deleteBatchCalls = 0;
    let failDelete = true;
    const mockR2 = {
      async put(key: string, value: ArrayBuffer | ArrayBufferView | ReadableStream<Uint8Array> | string) {
        const bytes =
          value instanceof ArrayBuffer
            ? new Uint8Array(value)
            : ArrayBuffer.isView(value)
              ? new Uint8Array(value.buffer, value.byteOffset, value.byteLength)
              : new TextEncoder().encode(String(value));
        bucketMap.set(key, new Uint8Array(bytes));
      },
      async get(key: string) {
        const found = bucketMap.get(key);
        if (!found) return null;
        return { body: null, async arrayBuffer() { return found.slice().buffer; } };
      },
      async delete(key: string | string[]) {
        deleteBatchCalls += 1;
        if (failDelete) throw new Error("r2 transient error");
        for (const k of Array.isArray(key) ? key : [key]) bucketMap.delete(k);
      },
    };

    const h = createHarness({
      RELAY_SECRET: "guard-sec",
      BLOB_MAX_BYTES: "600000",
      BLOB_MAX_TOTAL_BYTES: "1048576", // 1 MiB global cap
      BLOB_TTL_SECS: "300",
      BLOBS: mockR2,
    });

    const sAlice = await h.openSocket();
    const regA = await h.send(sAlice.ws, {
      type: "register",
      fingerprint: alice.fpr,
      public_key: alice.pub,
      sig_b64: await signDetachedB64(alice.priv, authPayload("pigeon-register", alice.fpr, String(sAlice.hello.nonce))),
      secret: "guard-sec",
      device_id: "cf_guard_alice_01",
    });
    const aliceToken = String(regA[0].token);

    const sBob = await h.openSocket();
    const regB = await h.send(sBob.ws, {
      type: "register",
      fingerprint: bob.fpr,
      public_key: bob.pub,
      sig_b64: await signDetachedB64(bob.priv, authPayload("pigeon-register", bob.fpr, String(sBob.hello.nonce))),
      secret: "guard-sec",
      device_id: "cf_guard_bob_01",
    });
    const bobToken = String(regB[0].token);

    // Alice uploads 600 KiB -> 201
    const up1 = await h.relay.fetch(
      new Request("https://relay.example/blobs", {
        method: "POST",
        headers: { Authorization: `Bearer ${aliceToken}` },
        body: new Uint8Array(600_000),
      }),
    );
    expect(up1.status).toBe(201);
    const j1 = (await up1.json()) as { blob_id: string; expires_at: number };

    // Bob tries 500 KiB (total 1.1 MB > 1 MiB global cap) -> 413 quota exceeded!
    const up2 = await h.relay.fetch(
      new Request("https://relay.example/blobs", {
        method: "POST",
        headers: { Authorization: `Bearer ${bobToken}` },
        body: new Uint8Array(500_000),
      }),
    );
    expect(up2.status).toBe(413);

    // Bob uploads 300 KiB (total 900 KB <= 1 MiB) -> 201
    const up3 = await h.relay.fetch(
      new Request("https://relay.example/blobs", {
        method: "POST",
        headers: { Authorization: `Bearer ${bobToken}` },
        body: new Uint8Array(300_000),
      }),
    );
    expect(up3.status).toBe(201);
    const j3 = (await up3.json()) as { blob_id: string; expires_at: number };

    // Alarm with failing R2 delete MUST preserve SQLite rows (no permanent R2 orphan leak!)
    const futureNow = Math.max(j1.expires_at, j3.expires_at) + 1000;
    const nowSpy = vi.spyOn(Date, "now").mockReturnValue(futureNow);
    try {
      await h.relay.alarm();
      expect(deleteBatchCalls).toBe(1);
      expect(bucketMap.size).toBe(2);
      const stillInDb = h.sql.exec("SELECT blob_id FROM blobs").toArray();
      expect(stillInDb).toHaveLength(2);

      // Once R2 recovers, single batch delete removes BOTH objects in 1 call and cleans SQLite
      failDelete = false;
      await h.relay.alarm();
      expect(deleteBatchCalls).toBe(2);
      expect(bucketMap.size).toBe(0);
      expect(h.sql.exec("SELECT blob_id FROM blobs").toArray()).toHaveLength(0);
    } finally {
      nowSpy.mockRestore();
    }

    // UnifiedPush 404 clears stored push_url automatically (RFC 8030 §5.2)
    await h.send(sBob.ws, {
      type: "set_push_webhook",
      req_id: "up_404",
      url: "https://up.example.org/UP?token=gone",
      kind: "unifiedpush",
    });
    sBob.ws.close();
    h.sockets.delete(sBob.ws);
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockResolvedValue(new Response(null, { status: 404 }));
    try {
      await h.send(sAlice.ws, { type: "send", to: bob.fpr, msg_id: "UP_GONE_MSG", blocks: ["cipher"] });
      await new Promise((r) => setTimeout(r, 20));
      expect(fetchSpy).toHaveBeenCalledTimes(1);
      const devRows = h.sql
        .exec<{ push_url: string; push_kind: string }>(
          "SELECT push_url, push_kind FROM devices WHERE device_id = 'cf_guard_bob_01'",
        )
        .toArray();
      expect(devRows[0]).toEqual({ push_url: "", push_kind: "" });
    } finally {
      fetchSpy.mockRestore();
    }

    // Push kind TOCTOU guard: switching kind from unifiedpush -> webhook on the same URL prevents stale 404 clear
    await h.send(sBob.ws, {
      type: "set_push_webhook",
      req_id: "up_switch_1",
      url: "https://up.example.org/UP?token=switched",
      kind: "webhook",
    });
    const clearedWrongKind = h.sql.exec("SELECT push_url, push_kind FROM devices WHERE device_id = 'cf_guard_bob_01'").toArray();
    expect(clearedWrongKind[0]).toEqual({ push_url: "https://up.example.org/UP?token=switched", push_kind: "webhook" });
    // Direct store-level check via relay alarm/fetch is covered; verify a 404 on webhook does NOT clear push_url
    sBob.ws.close();
    h.sockets.delete(sBob.ws);
    const fetchSpy404Webhook = vi.spyOn(globalThis, "fetch").mockResolvedValue(new Response(null, { status: 404 }));
    try {
      await h.send(sAlice.ws, { type: "send", to: bob.fpr, msg_id: "WH_404_KEEP", blocks: ["cipher"] });
      await new Promise((r) => setTimeout(r, 20));
      expect(fetchSpy404Webhook).toHaveBeenCalledTimes(1);
      const afterWh404 = h.sql
        .exec<{ push_url: string; push_kind: string }>(
          "SELECT push_url, push_kind FROM devices WHERE device_id = 'cf_guard_bob_01'",
        )
        .toArray();
      expect(afterWh404[0]).toEqual({ push_url: "https://up.example.org/UP?token=switched", push_kind: "webhook" });
    } finally {
      fetchSpy404Webhook.mockRestore();
    }
  });

  it("CF-1/CF-2: protects slow (>120s) uploads from alarm purge, uses put for exact 5 MiB and multipart for >5 MiB, and enforces concurrency cap across await", async () => {
    const bucketMap = new Map<string, Uint8Array>();
    let putCalls = 0;
    let mpCreates = 0;
    let mpParts = 0;
    let mpCompletes = 0;
    let releaseHeldDeletes: Array<() => void> = [];
    let holdDeletes = false;
    const mockR2 = {
      async put(key: string, value: ArrayBuffer | ArrayBufferView | ReadableStream<Uint8Array> | string) {
        putCalls += 1;
        const bytes =
          value instanceof ArrayBuffer
            ? new Uint8Array(value)
            : ArrayBuffer.isView(value)
              ? new Uint8Array(value.buffer, value.byteOffset, value.byteLength)
              : new TextEncoder().encode(String(value));
        bucketMap.set(key, new Uint8Array(bytes));
      },
      async get(key: string) {
        const found = bucketMap.get(key);
        if (!found) return null;
        return { body: null, async arrayBuffer() { return found.slice().buffer; } };
      },
      async delete(key: string | string[]) {
        if (holdDeletes) {
          await new Promise<void>((r) => { releaseHeldDeletes.push(r); });
        }
        for (const k of Array.isArray(key) ? key : [key]) bucketMap.delete(k);
      },
      async createMultipartUpload(key: string) {
        mpCreates += 1;
        const parts = new Map<number, Uint8Array>();
        return {
          async uploadPart(partNumber: number, value: ArrayBuffer | ArrayBufferView) {
            mpParts += 1;
            const bytes =
              value instanceof ArrayBuffer
                ? new Uint8Array(value)
                : new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
            parts.set(partNumber, new Uint8Array(bytes));
            return { partNumber, etag: `etag-${partNumber}` };
          },
          async complete(uploadedParts: Array<{ partNumber: number; etag: string }>) {
            mpCompletes += 1;
            const ordered = [...uploadedParts].sort((a, b) => a.partNumber - b.partNumber);
            const total = ordered.reduce((acc, p) => acc + (parts.get(p.partNumber)?.byteLength ?? 0), 0);
            const merged = new Uint8Array(total);
            let off = 0;
            for (const p of ordered) {
              const chunk = parts.get(p.partNumber)!;
              merged.set(chunk, off);
              off += chunk.byteLength;
            }
            bucketMap.set(key, merged);
          },
          async abort() {
            parts.clear();
          },
        };
      },
    };

    const h = createHarness({
      RELAY_SECRET: "stream-sec",
      BLOB_MAX_BYTES: String(8 * 1024 * 1024),
      BLOB_MAX_TOTAL_BYTES: String(32 * 1024 * 1024),
      BLOB_TTL_SECS: "300",
      BLOBS: mockR2,
    });

    const sAlice = await h.openSocket();
    const regA = await h.send(sAlice.ws, {
      type: "register",
      fingerprint: alice.fpr,
      public_key: alice.pub,
      sig_b64: await signDetachedB64(alice.priv, authPayload("pigeon-register", alice.fpr, String(sAlice.hello.nonce))),
      secret: "stream-sec",
      device_id: "cf_stream_alice_01",
    });
    const aliceToken = String(regA[0].token);

    // 1. Exact 5 MiB uses single BLOBS.put (1 subrequest), NOT multipart
    const exact5m = new Uint8Array(5 * 1024 * 1024);
    exact5m[0] = 0x50;
    exact5m[exact5m.length - 1] = 0x31;
    const res5m = await h.relay.fetch(
      new Request("https://relay.example/blobs", {
        method: "POST",
        headers: { Authorization: `Bearer ${aliceToken}` },
        body: exact5m,
      }),
    );
    expect(res5m.status).toBe(201);
    expect(putCalls).toBe(1);
    expect(mpCreates).toBe(0);

    // 2. 5 MiB + 16 KiB streams via R2 multipart (2 parts) and downloads identically
    const over5m = new Uint8Array(5 * 1024 * 1024 + 16 * 1024);
    over5m[0] = 0xaa;
    over5m[over5m.length - 1] = 0x55;
    const resMp = await h.relay.fetch(
      new Request("https://relay.example/blobs", {
        method: "POST",
        headers: { Authorization: `Bearer ${aliceToken}` },
        body: over5m,
      }),
    );
    expect(resMp.status).toBe(201);
    expect(mpCreates).toBe(1);
    expect(mpParts).toBe(2);
    expect(mpCompletes).toBe(1);
    const mpJson = (await resMp.json()) as { blob_id: string; size: number };
    const dlMp = await h.relay.fetch(
      new Request(`https://relay.example/blobs/${mpJson.blob_id}`, {
        method: "GET",
        headers: { Authorization: `Bearer ${aliceToken}` },
      }),
    );
    expect(dlMp.status).toBe(200);
    const dlBytes = new Uint8Array(await dlMp.arrayBuffer());
    expect(dlBytes.byteLength).toBe(over5m.byteLength);
    expect(dlBytes[0]).toBe(0xaa);
    expect(dlBytes[dlBytes.length - 1]).toBe(0x55);

    // 3. CF-1: Slow upload (>120s) survives alarm() mid-stream -> 201 and GET 200 (no silent orphan / 404!)
    let clock = 2_000_000_000_000;
    const nowSpy = vi.spyOn(Date, "now").mockImplementation(() => clock);
    try {
      let releaseSecondChunk!: () => void;
      const slowBody = new ReadableStream<Uint8Array>({
        async start(ctrl) {
          ctrl.enqueue(new Uint8Array([1, 2, 3, 4]));
          await new Promise<void>((r) => { releaseSecondChunk = r; });
          ctrl.enqueue(new Uint8Array([5, 6, 7, 8]));
          ctrl.close();
        },
      });
      const slowPromise = h.relay.fetch(
        new Request("https://relay.example/blobs", {
          method: "POST",
          headers: { Authorization: `Bearer ${aliceToken}` },
          body: slowBody,
          // @ts-expect-error Node fetch duplex option
          duplex: "half",
        }),
      );
      await new Promise((r) => setTimeout(r, 20));
      // Advance clock past 120s reservation TTL and run alarm() while upload is still active
      clock += 150_000;
      await h.relay.alarm();
      releaseSecondChunk();
      const slowRes = await slowPromise;
      expect(slowRes.status).toBe(201);
      const slowJson = (await slowRes.json()) as { blob_id: string; size: number };
      expect(slowJson.size).toBe(8);
      const slowGet = await h.relay.fetch(
        new Request(`https://relay.example/blobs/${slowJson.blob_id}`, {
          method: "GET",
          headers: { Authorization: `Bearer ${aliceToken}` },
        }),
      );
      expect(slowGet.status).toBe(200);
      expect(new Uint8Array(await slowGet.arrayBuffer())).toEqual(new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8]));

      // 4. CF-2: Concurrency cap (2) is enforced synchronously BEFORE await purgeExpiredBlobs
      clock += 600_000; // expire existing blobs so purgeExpiredBlobs awaits BLOBS.delete
      holdDeletes = true;
      releaseHeldDeletes = [];
      const p1 = h.relay.fetch(
        new Request("https://relay.example/blobs", {
          method: "POST",
          headers: { Authorization: `Bearer ${aliceToken}` },
          body: new Uint8Array([9, 9]),
        }),
      );
      const p2 = h.relay.fetch(
        new Request("https://relay.example/blobs", {
          method: "POST",
          headers: { Authorization: `Bearer ${aliceToken}` },
          body: new Uint8Array([8, 8]),
        }),
      );
      const p3 = h.relay.fetch(
        new Request("https://relay.example/blobs", {
          method: "POST",
          headers: { Authorization: `Bearer ${aliceToken}` },
          body: new Uint8Array([7, 7]),
        }),
      );
      await new Promise((r) => setTimeout(r, 40));
      holdDeletes = false;
      for (const rel of releaseHeldDeletes) rel();
      const responses = await Promise.all([p1, p2, p3]);
      const statuses = responses.map((r) => r.status).sort();
      expect(statuses).toEqual([201, 201, 429]);
      const concurrency429 = responses.find((r) => r.status === 429)!;
      const concurrencyRa = Number(concurrency429.headers.get("Retry-After"));
      expect(concurrencyRa).toBeGreaterThanOrEqual(1);
      expect(concurrency429.headers.get("Access-Control-Expose-Headers") ?? "").toContain("Retry-After");

      // 5. I-7: Per-account 30 req/min rate limit emits Retry-After header and exposes it via CORS
      clock += 600_000;
      let rateLimitedResp: Response | null = null;
      for (let i = 0; i < 32; i++) {
        const res = await h.relay.fetch(
          new Request("https://relay.example/blobs/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", {
            method: "GET",
            headers: { Authorization: `Bearer ${aliceToken}` },
          }),
        );
        if (res.status === 429) {
          rateLimitedResp = res;
          break;
        }
      }
      expect(rateLimitedResp).not.toBeNull();
      const ra = Number(rateLimitedResp!.headers.get("Retry-After"));
      expect(ra).toBeGreaterThanOrEqual(1);
      expect(ra).toBeLessThanOrEqual(60);
      expect(rateLimitedResp!.headers.get("Access-Control-Expose-Headers") ?? "").toContain("Retry-After");
    } finally {
      nowSpy.mockRestore();
    }
  });

  it("I-5: preserves expired blob SQLite index rows when optional BLOBS binding is temporarily absent, then cleans R2 and SQLite once restored", async () => {
    const bucketMap = new Map<string, Uint8Array>();
    let deleteCalls = 0;
    const mockBucket = {
      async put(key: string, value: ArrayBuffer | ArrayBufferView | ReadableStream | string) {
        if (typeof value === "string") {
          bucketMap.set(key, new TextEncoder().encode(value));
        } else if (value instanceof ArrayBuffer) {
          bucketMap.set(key, new Uint8Array(value));
        } else if (ArrayBuffer.isView(value)) {
          bucketMap.set(key, new Uint8Array(value.buffer, value.byteOffset, value.byteLength));
        } else {
          const buf = await new Response(value).arrayBuffer();
          bucketMap.set(key, new Uint8Array(buf));
        }
      },
      async get(key: string) {
        const bytes = bucketMap.get(key);
        if (!bytes) return null;
        return { body: new ReadableStream({ start(c) { c.enqueue(bytes); c.close(); } }), size: bytes.byteLength };
      },
      async delete(key: string | string[]) {
        deleteCalls += 1;
        for (const k of Array.isArray(key) ? key : [key]) bucketMap.delete(k);
      },
    };

    const h = createHarness({
      RELAY_SECRET: "i5-sec",
      BLOBS: mockBucket as unknown as R2Bucket,
      BLOB_TTL_SECS: "60",
    });
    const sAlice = await h.openSocket();
    const regFrames = await h.send(sAlice.ws, {
      type: "register",
      fingerprint: alice.fpr,
      public_key: alice.pub,
      sig_b64: await signDetachedB64(alice.priv, authPayload("pigeon-register", alice.fpr, String(sAlice.hello.nonce))),
      secret: "i5-sec",
      device_id: "cf_i5_alice_01",
    });
    const aliceToken = String(regFrames[0].token);

    const up = await h.relay.fetch(
      new Request("https://relay.example/blobs", {
        method: "POST",
        headers: { Authorization: `Bearer ${aliceToken}` },
        body: new Uint8Array([1, 2, 3, 4]),
      }),
    );
    expect(up.status).toBe(201);
    const { blob_id, expires_at } = (await up.json()) as { blob_id: string; expires_at: number };
    expect(bucketMap.has(`blobs/${blob_id}`)).toBe(true);

    // Temporarily remove optional BLOBS binding (simulating a redeploy without R2 bound)
    const relayInternal = h.relay as unknown as { env: { BLOBS?: unknown } };
    relayInternal.env.BLOBS = undefined;
    const futureNow = expires_at + 5_000;
    const nowSpy = vi.spyOn(Date, "now").mockReturnValue(futureNow);
    try {
      await h.relay.alarm();
      expect(deleteCalls).toBe(0);
      // SQLite row and R2 object MUST remain tracked (no permanent orphan!)
      expect(h.sql.exec("SELECT blob_id FROM blobs").toArray()).toHaveLength(1);
      expect(bucketMap.has(`blobs/${blob_id}`)).toBe(true);

      // Restore BLOBS binding -> alarm now batch-deletes R2 object and removes SQLite row
      relayInternal.env.BLOBS = mockBucket;
      await h.relay.alarm();
      expect(deleteCalls).toBe(1);
      expect(bucketMap.size).toBe(0);
      expect(h.sql.exec("SELECT blob_id FROM blobs").toArray()).toHaveLength(0);
    } finally {
      nowSpy.mockRestore();
    }
  });
});
