import * as openpgp from "openpgp";
import { beforeAll, describe, expect, it } from "vitest";
import {
  MemoryRoomStore,
  RoomEngine,
  RoomError,
  authPayload,
  authPayloadV2,
  constantTimeSecretEqual,
  parseRoomConfig,
  sha256Hex,
  type WireMessage,
} from "../src/index";

interface TestUser {
  name: string;
  fpr: string;
  pub: string;
  priv: openpgp.PrivateKey;
}

async function makeUser(name: string): Promise<TestUser> {
  const { privateKey, publicKey } = await openpgp.generateKey({
    type: "curve25519",
    userIDs: [{ name, email: `${name}@example.com` }],
    format: "armored",
  });
  const priv = await openpgp.readPrivateKey({ armoredKey: privateKey });
  const pubKey = await openpgp.readKey({ armoredKey: publicKey });
  return {
    name,
    fpr: pubKey.getFingerprint().toLowerCase(),
    pub: publicKey,
    priv,
  };
}

async function signChallenge(
  user: TestUser,
  kind: "pigeon-room-join" | "pigeon-room-auth",
  nonce: string,
): Promise<string> {
  const data = authPayload(kind, user.fpr, nonce);
  const msg = await openpgp.createMessage({ binary: data });
  const sig = (await openpgp.sign({
    message: msg,
    signingKeys: user.priv,
    detached: true,
    format: "binary",
  })) as Uint8Array;
  let bin = "";
  for (let i = 0; i < sig.length; i++) bin += String.fromCharCode(sig[i]);
  return btoa(bin);
}

describe("pigeon-room core", () => {
  let alice: TestUser;
  let bob: TestUser;
  let charlie: TestUser;

  beforeAll(async () => {
    [alice, bob, charlie] = await Promise.all([
      makeUser("alice"),
      makeUser("bob"),
      makeUser("charlie"),
    ]);
  });

  it("constantTimeSecretEqual matches equal secrets and rejects mismatches", async () => {
    expect(await constantTimeSecretEqual("top-secret-123", "top-secret-123")).toBe(true);
    expect(await constantTimeSecretEqual("top-secret-123", "top-secret-124")).toBe(false);
    expect(await constantTimeSecretEqual("short", "much-longer-secret")).toBe(false);
  });

  it("health probe reveals room metadata without leaking members", () => {
    const engine = new RoomEngine({
      config: parseRoomConfig({
        ROOM_MODE: "dm",
        ROOM_NAME: "Alice & Bob",
        ROOM_SECRET: "s3cr3t",
      }),
      store: new MemoryRoomStore(),
      transports: ["ws", "http"],
    });
    const h = engine.health();
    expect(h).toMatchObject({
      ok: true,
      kind: "pigeon-room",
      protocol: 2,
      mode: "dm",
      room_name: "Alice & Bob",
      requires_secret: true,
      transport: ["ws", "http"],
      limits: {
        max_blocks: 512,
        max_block_bytes: 16384,
        max_body_bytes: 2 * 1024 * 1024,
        sync_max_bytes: 1_500_000,
      },
    });
    expect("members" in h).toBe(false);
  });

  it("DM mode enforces secret, OpenPGP signature, anti-spoofing, and auto-locks at 2 members", async () => {
    const store = new MemoryRoomStore();
    const engine = new RoomEngine({
      config: parseRoomConfig({
        ROOM_MODE: "dm",
        ROOM_NAME: "私聊频道",
        ROOM_SECRET: "pigeon-pass-99",
      }),
      store,
      transports: ["http"],
    });

    // 错误口令被拒
    const cBad = await engine.issueChallenge();
    await expect(
      engine.join({
        fingerprint: alice.fpr,
        public_key: alice.pub,
        sig_b64: await signChallenge(alice, "pigeon-room-join", cBad.nonce),
        nonce: cBad.nonce,
        secret: "wrong",
      }),
    ).rejects.toMatchObject({ code: "bad_secret", httpStatus: 403 });

    // 指纹伪造被拒（用 Alice 公钥声称自己是 Bob）
    const cSpoof = await engine.issueChallenge();
    await expect(
      engine.join({
        fingerprint: bob.fpr,
        public_key: alice.pub,
        sig_b64: await signChallenge(alice, "pigeon-room-join", cSpoof.nonce),
        nonce: cSpoof.nonce,
        secret: "pigeon-pass-99",
      }),
    ).rejects.toMatchObject({ code: "fpr_mismatch" });

    // Alice 正常加入（携带 PQ bundle）
    const c1 = await engine.issueChallenge();
    const res1 = await engine.join({
      fingerprint: alice.fpr,
      public_key: alice.pub,
      bundle: '{"v":2,"tag":"alice-bundle"}',
      sig_b64: await signChallenge(alice, "pigeon-room-join", c1.nonce),
      nonce: c1.nonce,
      secret: "pigeon-pass-99",
    });
    expect(res1.fingerprint).toBe(alice.fpr);
    if ("status" in res1) throw new Error("expected member join result");
    expect(res1.room.members).toHaveLength(1);
    expect(res1.room.members[0].bundle).toBe('{"v":2,"tag":"alice-bundle"}');

    // 重放同一个 nonce 被拒
    await expect(
      engine.join({
        fingerprint: alice.fpr,
        public_key: alice.pub,
        sig_b64: await signChallenge(alice, "pigeon-room-join", c1.nonce),
        nonce: c1.nonce,
        secret: "pigeon-pass-99",
      }),
    ).rejects.toMatchObject({ code: "bad_nonce", httpStatus: 401 });

    // Bob 正常加入
    const c2 = await engine.issueChallenge();
    const res2 = await engine.join({
      fingerprint: bob.fpr,
      public_key: bob.pub,
      bundle: '{"v":2,"tag":"bob-bundle"}',
      sig_b64: await signChallenge(bob, "pigeon-room-join", c2.nonce),
      nonce: c2.nonce,
      secret: "pigeon-pass-99",
    });
    if ("status" in res2) throw new Error("expected member join result");
    expect(res2.room.members).toHaveLength(2);

    // 第 3 人 Charlie 即使知道口令也被 DM 自动锁房拦截
    const c3 = await engine.issueChallenge();
    await expect(
      engine.join({
        fingerprint: charlie.fpr,
        public_key: charlie.pub,
        sig_b64: await signChallenge(charlie, "pigeon-room-join", c3.nonce),
        nonce: c3.nonce,
        secret: "pigeon-pass-99",
      }),
    ).rejects.toMatchObject({ code: "room_full", httpStatus: 403 });

    // 已加入的 Alice 发消息给 Bob（Bob 无 live WS，进入离线队列）
    const sent = await engine.send(alice.fpr, {
      msg_id: "MSG0001",
      blocks: ["-----BEGIN PIGEON MESSAGE-----\n..."],
    });
    expect(sent.delivered).toBe(0);
    expect(sent.queued).toBe(1);
    expect(sent.recipients).toEqual([bob.fpr]);

    // Bob 通过 token 鉴权并 sync 收到离线消息；未 ACK 前重复 sync 仍保留，ACK 后清空（P0-5）
    const bobAuthedFpr = await engine.authenticateToken(res2.token);
    expect(bobAuthedFpr).toBe(bob.fpr);
    const sync1 = await engine.sync(bobAuthedFpr);
    expect(sync1.messages).toHaveLength(1);
    expect(sync1.messages[0].from).toBe(alice.fpr);
    expect(sync1.messages[0].msg_id).toBe("MSG0001");
    expect(sync1.messages[0].queue_id).toBeTruthy();
    expect(sync1.room.members).toHaveLength(2);

    // 未 ACK 再次 sync 仍可取回（防掉线/落库前丢信）
    const syncBeforeAck = await engine.sync(bobAuthedFpr);
    expect(syncBeforeAck.messages).toHaveLength(1);

    // 显式幂等 ACK 后清空
    const ackRes = await engine.ack(bobAuthedFpr, [sync1.messages[0].queue_id!]);
    expect(ackRes.acked).toBe(1);
    expect(ackRes.remaining).toBe(0);

    const sync2 = await engine.sync(bobAuthedFpr);
    expect(sync2.messages).toHaveLength(0);
  });

  it("ALLOWED_FPRS strictly blocks unlisted fingerprints even with valid secret", async () => {
    const engine = new RoomEngine({
      config: parseRoomConfig({
        ROOM_MODE: "group",
        ROOM_SECRET: "shared",
        ALLOWED_FPRS: `${alice.fpr.toUpperCase()}, ${bob.fpr}`,
      }),
      store: new MemoryRoomStore(),
      transports: ["http"],
    });

    const cCharlie = await engine.issueChallenge();
    await expect(
      engine.join({
        fingerprint: charlie.fpr,
        public_key: charlie.pub,
        sig_b64: await signChallenge(charlie, "pigeon-room-join", cCharlie.nonce),
        nonce: cCharlie.nonce,
        secret: "shared",
      }),
    ).rejects.toMatchObject({ code: "not_allowed", httpStatus: 403 });

    const cAlice = await engine.issueChallenge();
    const joined = await engine.join({
      fingerprint: alice.fpr,
      public_key: alice.pub,
      sig_b64: await signChallenge(alice, "pigeon-room-join", cAlice.nonce),
      nonce: cAlice.nonce,
      secret: "shared",
    });
    expect(joined.fingerprint).toBe(alice.fpr);
  });

  it("group mode fans out live to online members and queues for offline members, and supports leave", async () => {
    let clock = 1_700_000_000_000;
    const deliveredToBob: WireMessage[] = [];
    const broadcasts: Array<{ members: number }> = [];

    const engine = new RoomEngine({
      config: parseRoomConfig({
        ROOM_MODE: "group",
        ROOM_NAME: "核心研发群",
        QUEUE_TTL_SECS: "60",
        ALLOW_PUBLIC_ROOM: "true",
      }),
      store: new MemoryRoomStore(),
      transports: ["ws", "http"],
      now: () => clock,
      live: {
        deliverMessage(toFpr, msg) {
          if (toFpr === bob.fpr) {
            deliveredToBob.push(msg);
            return true;
          }
          return false;
        },
        broadcastRoomState(room) {
          broadcasts.push({ members: room.members.length });
        },
        listLiveOnlineFprs() {
          return [bob.fpr];
        },
      },
    });

    for (const u of [alice, bob, charlie]) {
      const ch = await engine.issueChallenge();
      await engine.join({
        fingerprint: u.fpr,
        public_key: u.pub,
        sig_b64: await signChallenge(u, "pigeon-room-join", ch.nonce),
        nonce: ch.nonce,
      });
    }

    expect(broadcasts.length).toBe(3);

    // Alice 群发 -> Bob 实时直投，Charlie 进离线队列
    const sendRes = await engine.send(alice.fpr, {
      msg_id: "GRP01",
      blocks: ["block-1", "block-2"],
    });
    expect(sendRes.delivered).toBe(1);
    expect(sendRes.queued).toBe(1);
    expect(deliveredToBob).toHaveLength(1);
    expect(deliveredToBob[0].blocks).toEqual(["block-1", "block-2"]);

    // Charlie auth 恢复并取走队列消息
    const cAuth = await engine.issueChallenge();
    const authRes = await engine.auth(
      {
        fingerprint: charlie.fpr,
        sig_b64: await signChallenge(charlie, "pigeon-room-auth", cAuth.nonce),
        nonce: cAuth.nonce,
        bundle: '{"v":2,"tag":"charlie-rotated"}',
      },
      { drainQueue: true },
    );
    expect(authRes.messages).toHaveLength(1);
    expect(authRes.messages?.[0].msg_id).toBe("GRP01");
    expect(authRes.room.members.find((m) => m.fingerprint === charlie.fpr)?.bundle).toBe(
      '{"v":2,"tag":"charlie-rotated"}',
    );

    // 离线消息过期后自动失效
    await engine.send(alice.fpr, { msg_id: "GRP02", blocks: ["expiring"] });
    clock += 120_000;
    const afterExpire = await engine.sync(charlie.fpr);
    expect(afterExpire.messages).toHaveLength(0);

    // Charlie 退群后不再能发送消息
    const left = await engine.leave(charlie.fpr);
    expect(left.room.members).toHaveLength(2);
    await expect(
      engine.send(charlie.fpr, { msg_id: "GRP03", blocks: ["nope"] }),
    ).rejects.toBeInstanceOf(RoomError);
  });

  it("P1-1: ALLOWED_FPRS 支持 4 位分组空格、遇到非法条目 fail-closed、撤权后自动踢出存量成员与 WS", async () => {
    // 非法指纹配置必须 fail-closed 抛错，绝不静默变成开放房间
    expect(() =>
      parseRoomConfig({ ROOM_MODE: "dm", ALLOWED_FPRS: "not-a-valid-fpr" }),
    ).toThrow(RoomError);

    // UI 4 位分组格式（逗号分隔）正常解析
    const groupedAlice = alice.fpr.toUpperCase().replace(/(.{4})/g, "$1 ").trim();
    const cfg = parseRoomConfig({
      ROOM_MODE: "group",
      ALLOWED_FPRS: `${groupedAlice}, ${bob.fpr}`,
    });
    expect(cfg.allowedFprs?.has(alice.fpr)).toBe(true);
    expect(cfg.allowedFprs?.has(bob.fpr)).toBe(true);

    // 存量 3 成员后将 ALLOWED_FPRS 收紧为 2 人 -> 快照自动剔除 Charlie 且触发 disconnectMember
    const sharedStore = new MemoryRoomStore();
    const openEngine = new RoomEngine({
      config: parseRoomConfig({ ROOM_MODE: "group", ALLOW_PUBLIC_ROOM: "true" }),
      store: sharedStore,
      transports: ["ws", "http"],
    });
    for (const u of [alice, bob, charlie]) {
      const ch = await openEngine.issueChallenge();
      await openEngine.join({
        fingerprint: u.fpr,
        public_key: u.pub,
        sig_b64: await signChallenge(u, "pigeon-room-join", ch.nonce),
        nonce: ch.nonce,
      });
    }
    const kicked: string[] = [];
    const tightened = new RoomEngine({
      config: cfg,
      store: sharedStore,
      transports: ["ws", "http"],
      live: {
        deliverMessage: () => false,
        disconnectMember: (fpr) => kicked.push(fpr),
      },
    });
    const snap = await tightened.buildSnapshot();
    expect(snap.room.members.map((m) => m.fingerprint)).toEqual([alice.fpr, bob.fpr]);
    expect(kicked).toContain(charlie.fpr);
  });

  it("P1-2: v2 挑战签名绑定 room_scope 与 bundleHash，错作用域或改 bundle 均拒绝", async () => {
    const engine = new RoomEngine({
      config: parseRoomConfig({ ROOM_MODE: "dm", ROOM_ID: "https://room-a.workers.dev", ALLOW_PUBLIC_ROOM: "true" }),
      store: new MemoryRoomStore(),
      transports: ["http"],
    });
    const bundle = '{"v":2,"owner":"alice"}';
    const bHash = await sha256Hex(bundle);

    const signV2 = async (scope: string, nonce: string, hash: string | null) => {
      const data = authPayloadV2({
        kind: "pigeon-room-join",
        scope,
        fpr: alice.fpr,
        nonce,
        bundleHash: hash,
      });
      const msg = await openpgp.createMessage({ binary: data });
      const sig = (await openpgp.sign({
        message: msg,
        signingKeys: alice.priv,
        detached: true,
        format: "binary",
      })) as Uint8Array;
      let bin = "";
      for (let i = 0; i < sig.length; i++) bin += String.fromCharCode(sig[i]);
      return btoa(bin);
    };

    // 错误作用域被拒绝
    const cBadScope = await engine.issueChallenge();
    await expect(
      engine.join({
        fingerprint: alice.fpr,
        public_key: alice.pub,
        bundle,
        sig_b64: await signV2("https://room-evil.workers.dev", cBadScope.nonce, bHash),
        nonce: cBadScope.nonce,
        auth_v: 2,
        room_scope: "https://room-evil.workers.dev",
      }),
    ).rejects.toMatchObject({ code: "bad_scope", httpStatus: 401 });

    // 篡改 bundle 导致 bundleHash 不匹配 -> 签名校验失败
    const cTamperedBundle = await engine.issueChallenge();
    await expect(
      engine.join({
        fingerprint: alice.fpr,
        public_key: alice.pub,
        bundle: '{"v":2,"owner":"tampered"}',
        sig_b64: await signV2("https://room-a.workers.dev", cTamperedBundle.nonce, bHash),
        nonce: cTamperedBundle.nonce,
        auth_v: 2,
        room_scope: "https://room-a.workers.dev",
      }),
    ).rejects.toMatchObject({ code: "bad_sig", httpStatus: 401 });

    // 完整匹配通过
    const cOk = await engine.issueChallenge();
    const ok = await engine.join({
      fingerprint: alice.fpr,
      public_key: alice.pub,
      bundle,
      sig_b64: await signV2("https://room-a.workers.dev", cOk.nonce, bHash),
      nonce: cOk.nonce,
      auth_v: 2,
      room_scope: "https://room-a.workers.dev",
    });
    expect(ok.fingerprint).toBe(alice.fpr);
  });

  it("P1-3 & P1-4 & P0-5: 退出成员不可被晚到更新复活；部分队列满不中断群发且支持幂等重试与字节分页", async () => {
    const store = new MemoryRoomStore();
    const engine = new RoomEngine({
      config: parseRoomConfig({ ROOM_MODE: "group", QUEUE_MAX: "10", SYNC_MAX_BYTES: "65536", ALLOW_PUBLIC_ROOM: "true" }),
      store,
      transports: ["http"],
    });
    for (const u of [alice, bob, charlie]) {
      const ch = await engine.issueChallenge();
      await engine.join({
        fingerprint: u.fpr,
        public_key: u.pub,
        sig_b64: await signChallenge(u, "pigeon-room-join", ch.nonce),
        nonce: ch.nonce,
      });
    }

    // 填满 Bob 队列（10 条），Charlie 空着（0 条）
    for (let i = 0; i < 10; i++) {
      await store.queuePush(
        {
          toFpr: bob.fpr,
          fromFpr: alice.fpr,
          msgId: `FILL_${i}`,
          blocks: ["X".repeat(20_000)],
          createdAt: Date.now() + i,
          expiresAt: Date.now() + 60_000,
        },
        10,
        Date.now(),
      );
    }

    // Alice 群发 -> Bob 队列满进入 failed_recipients，但 Charlie 仍成功入队，不中途抛错
    const fanout = await engine.send(alice.fpr, { msg_id: "FANOUT_1", blocks: ["hello-group"] });
    expect(fanout.queued).toBe(1);
    expect(fanout.failed_recipients).toEqual([{ fpr: bob.fpr, code: "queue_full" }]);

    // 同 msg_id 幂等重发不会给 Charlie 重复压入第二条
    await engine.send(alice.fpr, { msg_id: "FANOUT_1", blocks: ["hello-group"] });
    expect(await store.queueCount(charlie.fpr, Date.now())).toBe(1);

    // 字节分页：Bob 有 10 条 20KB 消息，单次 65536B 预算应分页返回 has_more=true
    const page1 = await engine.sync(bob.fpr, { maxBytes: 65536 });
    expect(page1.messages.length).toBeGreaterThan(0);
    expect(page1.messages.length).toBeLessThan(10);
    expect(page1.has_more).toBe(true);
    await engine.ack(bob.fpr, page1.messages.map((m) => m.queue_id!));
    const page2 = await engine.sync(bob.fpr, { maxBytes: 65536 });
    expect(page2.messages[0].msg_id).not.toBe(page1.messages[0].msg_id);

    // 并发退出防复活：Charlie 退出后，迟到的 memberUpdateIfExists 返回 not_found
    await engine.leave(charlie.fpr);
    const lateUpdate = await store.memberUpdateIfExists(charlie.fpr, { bundle: "late", updatedAt: Date.now() }, 1);
    expect(lateUpdate.status).toBe("not_found");
    expect(await store.memberGet(charlie.fpr)).toBeNull();
  });

  it("P1-19 & P1-20 & P1-22: 默认 fail-closed；sync 超大 bundle 明确报 bundle_too_large；响应预算计入成员快照并支持 omitMembers", async () => {
    // P1-22: 未配置 ROOM_SECRET 且未配置 ALLOWED_FPRS 且未显式 ALLOW_PUBLIC_ROOM=true -> 必须 fail-closed
    expect(() => parseRoomConfig({ ROOM_MODE: "dm" })).toThrow(RoomError);
    expect(() => parseRoomConfig({ ROOM_MODE: "group", ROOM_SECRET: "   " })).toThrow(RoomError);

    const store = new MemoryRoomStore();
    const engine = new RoomEngine({
      config: parseRoomConfig({
        ROOM_MODE: "group",
        ROOM_SECRET: "strict-secret",
        SYNC_MAX_BYTES: "65536",
      }),
      store,
      transports: ["http"],
    });

    const c1 = await engine.issueChallenge();
    await engine.join({
      fingerprint: alice.fpr,
      public_key: alice.pub,
      bundle: '{"v":2,"owner":"alice"}',
      sig_b64: await signChallenge(alice, "pigeon-room-join", c1.nonce),
      nonce: c1.nonce,
      secret: "strict-secret",
    });

    // P1-22: 即使已加入成员，无 secret 调用 /join 仍应拒绝（应走 /auth）
    const c1Again = await engine.issueChallenge();
    await expect(
      engine.join({
        fingerprint: alice.fpr,
        public_key: alice.pub,
        sig_b64: await signChallenge(alice, "pigeon-room-join", c1Again.nonce),
        nonce: c1Again.nonce,
      }),
    ).rejects.toMatchObject({ code: "bad_secret", httpStatus: 403 });

    // P1-19: sync 上传超过 65536 字节的 bundle 必须显式返回 bundle_too_large，绝不静默跳过
    await expect(
      engine.sync(alice.fpr, { bundle: "A".repeat(70_000) }),
    ).rejects.toMatchObject({ code: "bundle_too_large", httpStatus: 413 });

    // P1-19: 合法 bundle 更新返回准确 bundle_hash 回执
    const nextBundle = '{"v":2,"owner":"alice","gen":2}';
    const syncOk = await engine.sync(alice.fpr, { bundle: nextBundle });
    expect(syncOk.bundle_hash).toBe(await sha256Hex(nextBundle));

    // P1-20: omitMembers=true 时不回传成员列表，节省字节预算
    const syncCompact = await engine.sync(alice.fpr, { omitMembers: true });
    expect(syncCompact.members_omitted).toBe(true);
    expect(syncCompact.room.members).toHaveLength(0);
  });

  it("P1-20 (strict budget + member pagination): 128 人 × 58 KiB 密钥束的 join/auth/sync 响应严格 <= 1,500,000 B 且可翻页收齐全部成员与消息", async () => {
    const store = new MemoryRoomStore();
    const budget = 1_500_000;
    const engine = new RoomEngine({
      config: parseRoomConfig({
        ROOM_MODE: "group",
        MAX_MEMBERS: "128",
        SYNC_MAX_BYTES: String(budget),
        ALLOW_PUBLIC_ROOM: "true",
      }),
      store,
      transports: ["http"],
    });

    const bigBundle = JSON.stringify({ v: 2, pad: "B".repeat(58_000) });
    const now = Date.now();
    // 预填充 127 个超大密钥束成员 + Alice（共 128 人，总成员快照约 7.5 MiB）
    for (let i = 0; i < 127; i += 1) {
      const fpr = i.toString(16).padStart(40, "0");
      await store.memberJoinAtomic(
        {
          fingerprint: fpr,
          publicKey: `-----BEGIN PGP PUBLIC KEY BLOCK-----\nFAKE_${i}\n-----END PGP PUBLIC KEY BLOCK-----`,
          bundle: bigBundle,
          joinedAt: now + i,
          updatedAt: now + i,
        },
        128,
      );
    }

    // 预塞入 2 条发给 Alice 的离线消息
    for (let m = 0; m < 2; m += 1) {
      await store.queuePush(
        {
          toFpr: alice.fpr,
          fromFpr: "0".repeat(40),
          msgId: `HUGE_ROOM_MSG_${m}`,
          blocks: ["C".repeat(4096)],
          createdAt: now + m,
          expiresAt: now + 60_000,
        },
        500,
        now,
      );
    }

    const enc = new TextEncoder();
    const ch = await engine.issueChallenge();
    const joinRes = await engine.join(
      {
        fingerprint: alice.fpr,
        public_key: alice.pub,
        bundle: bigBundle,
        sig_b64: await signChallenge(alice, "pigeon-room-join", ch.nonce),
        nonce: ch.nonce,
      },
      { peekQueue: true },
    );
    if ("status" in joinRes) throw new Error("expected member join result");

    // 首次 join 响应 UTF-8 字节严格 <= 1,500,000 B（此前为 ~7.6 MB 直接爆 Vercel 4.5MB 限制）
    expect(enc.encode(JSON.stringify(joinRes)).byteLength).toBeLessThanOrEqual(budget);
    expect(joinRes.members_has_more).toBe(true);
    expect(typeof joinRes.members_next_cursor).toBe("number");
    expect(joinRes.members_total).toBe(128);
    expect(joinRes.has_more).toBe(true);

    // 按游标分页拉齐全部 128 名成员，每一页均严格 <= budget
    const collectedFprs = new Set<string>(joinRes.room.members.map((m) => m.fingerprint));
    const collectedMsgIds = new Set<string>((joinRes.messages ?? []).map((m) => m.msg_id));
    let cursor: number | null = joinRes.members_next_cursor ?? null;
    let pages = 1;
    let lastHasMore = joinRes.has_more ?? false;
    while (cursor !== null && pages < 32) {
      const page = await engine.sync(alice.fpr, { membersCursor: cursor });
      expect(enc.encode(JSON.stringify(page)).byteLength).toBeLessThanOrEqual(budget);
      for (const m of page.room.members) collectedFprs.add(m.fingerprint);
      for (const msg of page.messages) collectedMsgIds.add(msg.msg_id);
      lastHasMore = page.has_more ?? false;
      cursor = page.members_has_more ? (page.members_next_cursor ?? null) : null;
      pages += 1;
    }
    expect(collectedFprs.size).toBe(128);
    expect(collectedFprs.has(alice.fpr)).toBe(true);

    // 若消息尚未完全收完，以 omitMembers=true 拉完并同样严格 <= budget
    if (lastHasMore || collectedMsgIds.size < 2) {
      const msgPage = await engine.sync(alice.fpr, { omitMembers: true });
      expect(enc.encode(JSON.stringify(msgPage)).byteLength).toBeLessThanOrEqual(budget);
      for (const msg of msgPage.messages) collectedMsgIds.add(msg.msg_id);
    }
    expect(collectedMsgIds.size).toBe(2);

    // P1-20: 超大群 leave() 不返回残缺成员列表，显式省略成员并携带 members_total，且严格 <= budget
    const leaveRes = await engine.leave(alice.fpr);
    expect(enc.encode(JSON.stringify(leaveRes)).byteLength).toBeLessThanOrEqual(budget);
    expect(leaveRes.members_omitted).toBe(true);
    expect(leaveRes.room.members).toHaveLength(0);
    expect(leaveRes.members_total).toBe(127);
  });

  it("P1-20 (admission + legacy oversized tombstone): 拒绝 96×16KB 单条超大消息入队，并对历史遗留超大行以紧凑墓碑出队且严格 <= 1,500,000 B", async () => {
    const store = new MemoryRoomStore();
    const budget = 1_500_000;
    const engine = new RoomEngine({
      config: parseRoomConfig({
        ROOM_MODE: "dm",
        ROOM_SECRET: "oversize-sec",
        SYNC_MAX_BYTES: String(budget),
      }),
      store,
      transports: ["http"],
    });

    const chA = await engine.issueChallenge();
    await engine.join({
      fingerprint: alice.fpr,
      public_key: alice.pub,
      sig_b64: await signChallenge(alice, "pigeon-room-join", chA.nonce),
      nonce: chA.nonce,
      secret: "oversize-sec",
    });
    const chB = await engine.issueChallenge();
    await engine.join({
      fingerprint: bob.fpr,
      public_key: bob.pub,
      sig_b64: await signChallenge(bob, "pigeon-room-join", chB.nonce),
      nonce: chB.nonce,
      secret: "oversize-sec",
    });

    // 1. 新发送 96 × 16,000 B（约 1,536,316 B）必须在入队前直接返回 413 payload_too_large
    const hugeBlocks = Array.from({ length: 96 }, () => "A".repeat(16_000));
    await expect(
      engine.send(alice.fpr, { msg_id: "HUGE_ADMIT", blocks: hugeBlocks }),
    ).rejects.toMatchObject({ code: "payload_too_large", httpStatus: 413 });

    // 2. 模拟历史遗留直接落库的一条 1,536,316 B 超大行 + 其后一条正常消息
    const now = Date.now();
    await store.queuePush(
      {
        toFpr: bob.fpr,
        fromFpr: alice.fpr,
        msgId: "LEGACY_HUGE",
        blocks: hugeBlocks,
        createdAt: now,
        expiresAt: now + 60_000,
      },
      100,
      now,
    );
    await store.queuePush(
      {
        toFpr: bob.fpr,
        fromFpr: alice.fpr,
        msgId: "NORMAL_AFTER",
        blocks: ["normal-block"],
        createdAt: now + 1,
        expiresAt: now + 60_000,
      },
      100,
      now,
    );

    const enc = new TextEncoder();
    // 带成员快照的 sync 绝不超限，退回空消息 + has_more=true
    const page1 = await engine.sync(bob.fpr);
    expect(enc.encode(JSON.stringify(page1)).byteLength).toBeLessThanOrEqual(budget);
    expect(page1.messages).toHaveLength(0);
    expect(page1.has_more).toBe(true);

    // 省略成员后的 sync 依然严格 <= 1,500,000 B，下发紧凑 oversized 墓碑供客户端报错并 ACK 清空队列
    const page2 = await engine.sync(bob.fpr, { omitMembers: true });
    expect(enc.encode(JSON.stringify(page2)).byteLength).toBeLessThanOrEqual(budget);
    expect(page2.messages).toHaveLength(1);
    expect(page2.messages[0].msg_id).toBe("LEGACY_HUGE");
    expect(page2.messages[0].oversized).toBe(true);
    expect(page2.messages[0].blocks).toEqual([]);
    expect(page2.has_more).toBe(true);

    // ACK 掉超大墓碑后，后续正常消息顺畅下发
    await engine.ack(bob.fpr, [page2.messages[0].queue_id!]);
    const page3 = await engine.sync(bob.fpr, { omitMembers: true });
    expect(enc.encode(JSON.stringify(page3)).byteLength).toBeLessThanOrEqual(budget);
    expect(page3.messages.map((m) => m.msg_id)).toEqual(["NORMAL_AFTER"]);
    expect(page3.has_more).toBe(false);
  });

  it("NEW3-P0-01: SYNC_MAX_BYTES 严格封顶 1,500,000 B；128 人全在线最大准入消息绝不被误标墓碑；缩小 maxBytes 拉取绝不误杀正常消息", async () => {
    // 1. 环境变量尝试配置 2,000,000 必须严格封顶 1,500,000 B
    const clampedCfg = parseRoomConfig({
      ROOM_MODE: "group",
      ROOM_SECRET: "clamp-sec",
      SYNC_MAX_BYTES: "2000000",
    });
    expect(clampedCfg.syncMaxBytes).toBe(1_500_000);

    // 2. 128 人全员在线场景：1,495,313 B 必须在 send 准入阶段直接 413 拒绝；而恰低于安全准入上限的消息入队后，在全员在线 omitMembers=true 同步中必须原样送达绝不墓碑化
    const store128 = new MemoryRoomStore();
    const now = Date.now();
    const engine128 = new RoomEngine({
      config: parseRoomConfig({
        ROOM_MODE: "group",
        MAX_MEMBERS: "128",
        ROOM_SECRET: "grp128",
        SYNC_MAX_BYTES: "1500000",
      }),
      store: store128,
      transports: ["http"],
      now: () => now,
    });
    for (let i = 0; i < 126; i += 1) {
      const fpr = i.toString(16).padStart(40, "0");
      await store128.memberJoinAtomic(
        {
          fingerprint: fpr,
          publicKey: `PUB_${i}`,
          bundle: null,
          joinedAt: now,
          updatedAt: now,
        },
        128,
      );
      await store128.presenceTouch(fpr, now + 60_000);
    }
    for (const u of [alice, bob]) {
      const ch = await engine128.issueChallenge();
      await engine128.join({
        fingerprint: u.fpr,
        public_key: u.pub,
        sig_b64: await signChallenge(u, "pigeon-room-join", ch.nonce),
        nonce: ch.nonce,
        secret: "grp128",
      });
    }
    // 约 1,495,313 B（93×16KB + 7KB）必须被准入拒绝，避免事后被 128 online 数组挤爆成墓碑
    const borderlineBlocks = [...Array.from({ length: 93 }, () => "A".repeat(16_000)), "A".repeat(7_000)];
    await expect(
      engine128.send(alice.fpr, { msg_id: "BORDERLINE_OVER", blocks: borderlineBlocks }),
    ).rejects.toMatchObject({ code: "payload_too_large", httpStatus: 413 });

    // 合法准入的最大级消息（92×16KB ≈ 1,472,300 B）必须成功入队，且 128 人全在线 omitMembers=true 原样送达！
    const safeLargeBlocks = Array.from({ length: 92 }, () => "B".repeat(16_000));
    await engine128.send(alice.fpr, { msg_id: "SAFE_LARGE_128", blocks: safeLargeBlocks });
    const enc = new TextEncoder();
    const synced128 = await engine128.sync(bob.fpr, { omitMembers: true });
    expect(synced128.online).toHaveLength(128);
    expect(enc.encode(JSON.stringify(synced128)).byteLength).toBeLessThanOrEqual(1_500_000);
    expect(synced128.messages).toHaveLength(1);
    expect(synced128.messages[0].msg_id).toBe("SAFE_LARGE_128");
    expect(synced128.messages[0].oversized).toBeUndefined();
    expect(synced128.messages[0].blocks).toHaveLength(92);

    // 3. 合法 80KB DM 消息在调用方传入较小 maxBytes=65536 时，绝不可返回 oversized 墓碑，必须退回空+has_more，待全额预算完整送达
    const dmStore = new MemoryRoomStore();
    const dmEngine = new RoomEngine({
      config: parseRoomConfig({
        ROOM_MODE: "dm",
        ROOM_SECRET: "dm-small-budget",
        SYNC_MAX_BYTES: "1500000",
      }),
      store: dmStore,
      transports: ["http"],
    });
    for (const u of [alice, bob]) {
      const ch = await dmEngine.issueChallenge();
      await dmEngine.join({
        fingerprint: u.fpr,
        public_key: u.pub,
        sig_b64: await signChallenge(u, "pigeon-room-join", ch.nonce),
        nonce: ch.nonce,
        secret: "dm-small-budget",
      });
    }
    const blocks80k = Array.from({ length: 5 }, () => "Z".repeat(16_000));
    await dmEngine.send(alice.fpr, { msg_id: "DM_80K_VALID", blocks: blocks80k });

    const smallBudgetPage = await dmEngine.sync(bob.fpr, { omitMembers: true, maxBytes: 65536 });
    expect(enc.encode(JSON.stringify(smallBudgetPage)).byteLength).toBeLessThanOrEqual(65536);
    expect(smallBudgetPage.messages).toHaveLength(0);
    expect(smallBudgetPage.has_more).toBe(true);

    // 紧接着用默认全额预算同步，完整收到 5 个密文块，毫发无损！
    const fullBudgetPage = await dmEngine.sync(bob.fpr, { omitMembers: true });
    expect(fullBudgetPage.messages).toHaveLength(1);
    expect(fullBudgetPage.messages[0].msg_id).toBe("DM_80K_VALID");
    expect(fullBudgetPage.messages[0].oversized).toBeUndefined();
    expect(fullBudgetPage.messages[0].blocks).toHaveLength(5);
  });

  it("NEW4-P0-01: 有待收消息的房间扩容 MAX_MEMBERS（2→128→256）或调低 SYNC_MAX_BYTES（1.5MB→64KB）绝不误标墓碑删信", async () => {
    const enc = new TextEncoder();
    const now = Date.now();

    // 场景 A：存量队列已有旧版 2 人房遗留的 1,495,677 B 消息，随后扩容到 128/256 人且全员在线
    const growStore = new MemoryRoomStore();
    const growEngineOld = new RoomEngine({
      config: parseRoomConfig({ ROOM_MODE: "group", MAX_MEMBERS: "2", ROOM_SECRET: "grow-sec", SYNC_MAX_BYTES: "1500000" }),
      store: growStore,
      transports: ["http"],
      now: () => now,
    });
    for (const u of [alice, bob]) {
      const ch = await growEngineOld.issueChallenge();
      await growEngineOld.join({
        fingerprint: u.fpr,
        public_key: u.pub,
        sig_b64: await signChallenge(u, "pigeon-room-join", ch.nonce),
        nonce: ch.nonce,
        secret: "grow-sec",
      });
    }
    // 直接塞入 1,495,600 B 级别遗留消息（模拟旧版 4KB 预留准入）
    const legacyBorderBlocks = [...Array.from({ length: 93 }, () => "A".repeat(16_000)), "A".repeat(7_000)];
    await growStore.queuePush(
      {
        toFpr: bob.fpr,
        fromFpr: alice.fpr,
        msgId: "LEGACY_NEAR_1500K",
        blocks: legacyBorderBlocks,
        createdAt: now,
        expiresAt: now + 60_000,
      },
      100,
      now,
    );
    // 扩容到 256 人且 254 个 64-hex 成员全员在线
    for (let i = 0; i < 254; i += 1) {
      const fpr64 = i.toString(16).padStart(64, "0");
      await growStore.memberJoinAtomic(
        { fingerprint: fpr64, publicKey: `PUB_${i}`, bundle: null, joinedAt: now, updatedAt: now },
        256,
      );
      await growStore.presenceTouch(fpr64, now + 60_000);
    }
    const growEngine256 = new RoomEngine({
      config: parseRoomConfig({ ROOM_MODE: "group", MAX_MEMBERS: "256", ROOM_SECRET: "grow-sec", SYNC_MAX_BYTES: "1500000" }),
      store: growStore,
      transports: ["http"],
      now: () => now,
    });
    const grownSync = await growEngine256.sync(bob.fpr, { omitMembers: true });
    expect(enc.encode(JSON.stringify(grownSync)).byteLength).toBeLessThanOrEqual(1_500_000);
    expect(grownSync.online_omitted).toBe(true);
    expect(grownSync.messages).toHaveLength(1);
    expect(grownSync.messages[0].msg_id).toBe("LEGACY_NEAR_1500K");
    expect(grownSync.messages[0].oversized).toBeUndefined();
    expect(grownSync.messages[0].blocks).toHaveLength(94);

    // 场景 B：有 80KB 待收消息的房间，运维临时把服务端 SYNC_MAX_BYTES 从 1,500,000 调低到 65,536
    const shrinkStore = new MemoryRoomStore();
    const shrinkEngineBefore = new RoomEngine({
      config: parseRoomConfig({ ROOM_MODE: "group", MAX_MEMBERS: "128", ROOM_SECRET: "shr-sec", SYNC_MAX_BYTES: "1500000" }),
      store: shrinkStore,
      transports: ["http"],
      now: () => now,
    });
    for (const u of [alice, bob]) {
      const ch = await shrinkEngineBefore.issueChallenge();
      await shrinkEngineBefore.join({
        fingerprint: u.fpr,
        public_key: u.pub,
        sig_b64: await signChallenge(u, "pigeon-room-join", ch.nonce),
        nonce: ch.nonce,
        secret: "shr-sec",
      });
    }
    await shrinkEngineBefore.send(alice.fpr, {
      msg_id: "PENDING_80K_BEFORE_SHRINK",
      blocks: Array.from({ length: 5 }, () => "Q".repeat(16_000)),
    });
    const shrinkEngineAfter = new RoomEngine({
      config: parseRoomConfig({ ROOM_MODE: "group", MAX_MEMBERS: "128", ROOM_SECRET: "shr-sec", SYNC_MAX_BYTES: "65536" }),
      store: shrinkStore,
      transports: ["http"],
      now: () => now,
    });
    const shrunkSync = await shrinkEngineAfter.sync(bob.fpr, { omitMembers: true });
    expect(enc.encode(JSON.stringify(shrunkSync)).byteLength).toBeLessThanOrEqual(65_536);
    // 绝不返回 oversized 墓碑，保留在队列中！
    expect(shrunkSync.messages).toHaveLength(0);
    expect(shrunkSync.has_more).toBe(true);
    expect(await shrinkStore.queueCount(bob.fpr, now)).toBe(1);

    // 恢复 SYNC_MAX_BYTES=1,500,000 后原消息完好无损送达！
    const restoredSync = await shrinkEngineBefore.sync(bob.fpr, { omitMembers: true });
    expect(restoredSync.messages).toHaveLength(1);
    expect(restoredSync.messages[0].msg_id).toBe("PENDING_80K_BEFORE_SHRINK");
    expect(restoredSync.messages[0].oversized).toBeUndefined();
    expect(restoredSync.messages[0].blocks).toHaveLength(5);
  });

  it("NEW5-P0-02: 紧贴 1,500,000 B 精确上限（1,499,969/1,499,970/1,499,990/1,500,000 B）必须原样送达，1,500,001 B 才墓碑化", async () => {
    const enc = new TextEncoder();
    const fixedNow = 1_797_400_000_000;

    // 针对每一个精确整页目标字节数构造单条遗留队列行，验证 MemoryRoomStore 精确到单字节零误删
    const targets = [1_499_969, 1_499_970, 1_499_990, 1_500_000, 1_500_001];
    for (const targetBytes of targets) {
      const store = new MemoryRoomStore();
      const engine = new RoomEngine({
        config: parseRoomConfig({
          ROOM_MODE: "group",
          ROOM_NAME: "密鸽房间",
          MAX_MEMBERS: "2",
          ROOM_SECRET: "edge-sec",
          SYNC_MAX_BYTES: "1500000",
        }),
        store,
        transports: ["http"],
        now: () => fixedNow,
      });
      for (const u of [alice, bob]) {
        const ch = await engine.issueChallenge();
        await engine.join({
          fingerprint: u.fpr,
          public_key: u.pub,
          sig_b64: await signChallenge(u, "pigeon-room-join", ch.nonce),
          nonce: ch.nonce,
          secret: "edge-sec",
        });
      }
      // 先测算空块基准信封长度（online_omitted=true 最小合法单页），精确反推尾块长度
      const baseBlocks = [...Array.from({ length: 93 }, () => "E".repeat(16_000)), ""];
      const probePushed = await store.queuePush(
        {
          toFpr: bob.fpr,
          fromFpr: alice.fpr,
          msgId: "edge",
          blocks: baseBlocks,
          createdAt: fixedNow,
          expiresAt: fixedNow + 60_000,
        },
        100,
        fixedNow,
      );
      expect(probePushed.ok).toBe(true);
      const probeWire = {
        queue_id: probePushed.id!,
        from: alice.fpr,
        msg_id: "edge",
        blocks: baseBlocks,
        created_at: fixedNow,
      };
      const basePageBytes = enc.encode(
        JSON.stringify({
          room: { mode: "group", name: "密鸽房间", max_members: 2, members: [] },
          online: [],
          messages: [probeWire],
          has_more: false,
          bundle_hash: null,
          members_omitted: true,
          online_omitted: true,
          members_total: 2,
        }),
      ).byteLength;
      await store.queueAck(bob.fpr, [probePushed.id!]);

      const tailLen = targetBytes - basePageBytes;
      expect(tailLen).toBeGreaterThan(0);
      const exactBlocks = [...Array.from({ length: 93 }, () => "E".repeat(16_000)), "X".repeat(tailLen)];
      const pushed = await store.queuePush(
        {
          toFpr: bob.fpr,
          fromFpr: alice.fpr,
          msgId: "edge",
          blocks: exactBlocks,
          createdAt: fixedNow,
          expiresAt: fixedNow + 60_000,
        },
        100,
        fixedNow,
      );
      expect(pushed.ok).toBe(true);
      // queue_id 位数变化时微调一次确保整页长度精确等于 targetBytes
      const idDelta = pushed.id!.length - probePushed.id!.length;
      if (idDelta !== 0) {
        await store.queueAck(bob.fpr, [pushed.id!]);
        exactBlocks[exactBlocks.length - 1] = "X".repeat(tailLen - idDelta);
        const pushed2 = await store.queuePush(
          {
            toFpr: bob.fpr,
            fromFpr: alice.fpr,
            msgId: "edge",
            blocks: exactBlocks,
            createdAt: fixedNow,
            expiresAt: fixedNow + 60_000,
          },
          100,
          fixedNow,
        );
        expect(pushed2.ok).toBe(true);
      }

      // 缩小预算 1,499,999 B 绝不可墓碑化
      const reduced = await engine.sync(bob.fpr, { omitMembers: true, maxBytes: 1_499_999 });
      expect(reduced.messages.some((m) => m.oversized)).toBe(false);

      // 全额 1,500,000 B 精确判定
      const page = await engine.sync(bob.fpr, { omitMembers: true });
      const actualBytes = enc.encode(JSON.stringify(page)).byteLength;
      expect(actualBytes).toBeLessThanOrEqual(1_500_000);
      expect(page.messages).toHaveLength(1);
      if (targetBytes <= 1_500_000) {
        expect(actualBytes).toBe(targetBytes);
        expect(page.messages[0].oversized).toBeUndefined();
        expect(page.messages[0].blocks).toEqual(exactBlocks);
        expect(page.has_more).toBe(false);
      } else {
        expect(page.messages[0].oversized).toBe(true);
        expect(page.messages[0].blocks).toEqual([]);
      }
    }
  });
});
