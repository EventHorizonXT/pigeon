import * as openpgp from "openpgp";
import { beforeAll, describe, expect, it } from "vitest";
import {
  MemoryRoomStore,
  RoomEngine,
  authPayload,
  authPayloadV2,
  isPendingJoinResponse,
  parseRoomConfig,
  sha256Hex,
  type RoomSnapshot,
} from "../src/index.js";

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
  const pub = await openpgp.readKey({ armoredKey: publicKey });
  return { name, fpr: pub.getFingerprint().toLowerCase(), pub: publicKey, priv };
}

async function signBytes(user: TestUser, data: Uint8Array): Promise<string> {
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

async function joinUser(
  engine: RoomEngine,
  user: TestUser,
  opts: { secret?: string; note?: string; bundle?: string; scope?: string } = {},
) {
  const ch = await engine.issueChallenge();
  const bundle = opts.bundle ?? null;
  const payload = opts.scope
    ? authPayloadV2({
        kind: "pigeon-room-join",
        scope: opts.scope,
        fpr: user.fpr,
        nonce: ch.nonce,
        bundleHash: bundle ? await sha256Hex(bundle) : null,
      })
    : authPayload("pigeon-room-join", user.fpr, ch.nonce);
  return engine.join(
    {
      fingerprint: user.fpr,
      public_key: user.pub,
      bundle,
      sig_b64: await signBytes(user, payload),
      nonce: ch.nonce,
      secret: opts.secret,
      note: opts.note,
      auth_v: opts.scope ? 2 : 1,
      room_scope: opts.scope,
    },
    { peekQueue: true, expectedScope: opts.scope },
  );
}

async function authUser(engine: RoomEngine, user: TestUser, scope?: string) {
  const ch = await engine.issueChallenge();
  const payload = scope
    ? authPayloadV2({ kind: "pigeon-room-auth", scope, fpr: user.fpr, nonce: ch.nonce, bundleHash: null })
    : authPayload("pigeon-room-auth", user.fpr, ch.nonce);
  return engine.auth(
    {
      fingerprint: user.fpr,
      sig_b64: await signBytes(user, payload),
      nonce: ch.nonce,
      auth_v: scope ? 2 : 1,
      room_scope: scope,
    },
    { peekQueue: true, expectedScope: scope },
  );
}

describe("Group Admin Join Approval + Member Management (core)", () => {
  let alice: TestUser;
  let bob: TestUser;
  let carol: TestUser;
  let dave: TestUser;

  beforeAll(async () => {
    [alice, bob, carol, dave] = await Promise.all([
      makeUser("Alice"),
      makeUser("Bob"),
      makeUser("Carol"),
      makeUser("Dave"),
    ]);
  });

  it("validates ADMIN_FPRS strictly, exposes only boolean join_approval in health, and disables JOIN_APPROVAL in DM mode", () => {
    expect(() =>
      parseRoomConfig({
        ROOM_MODE: "group",
        ROOM_SECRET: "sec",
        JOIN_APPROVAL: "true",
        ADMIN_FPRS: "not-a-fpr",
      }),
    ).toThrow(/ADMIN_FPRS/);

    expect(() =>
      parseRoomConfig({
        ROOM_MODE: "group",
        ROOM_SECRET: "sec",
        ADMIN_FPRS: " , ; ",
      }),
    ).toThrow(/ADMIN_FPRS/);

    // 4 位分组空格正常解析
    const spaced = alice.fpr.replace(/(.{4})/g, "$1 ").trim().toUpperCase();
    const groupCfg = parseRoomConfig({
      ROOM_MODE: "group",
      ROOM_SECRET: "sec",
      JOIN_APPROVAL: "true",
      ADMIN_FPRS: spaced,
    });
    expect(groupCfg.joinApproval).toBe(true);
    expect(groupCfg.adminFprs?.has(alice.fpr)).toBe(true);

    const groupEngine = new RoomEngine({ config: groupCfg, store: new MemoryRoomStore(), transports: ["http"] });
    const h = groupEngine.health();
    expect(h.join_approval).toBe(true);
    expect("admin_fprs" in h).toBe(false);
    expect("pending_join_count" in h).toBe(false);

    // DM 模式强制忽略 JOIN_APPROVAL
    const dmCfg = parseRoomConfig({
      ROOM_MODE: "dm",
      ROOM_SECRET: "sec",
      JOIN_APPROVAL: "true",
    });
    expect(dmCfg.joinApproval).toBe(false);
    const dmEngine = new RoomEngine({ config: dmCfg, store: new MemoryRoomStore(), transports: ["ws", "http"] });
    expect(dmEngine.health().join_approval).toBeUndefined();
  });

  it("bootstraps founding owner atomically under concurrent first joins and isolates pending applicants with zero leakage", async () => {
    const store = new MemoryRoomStore();
    const notifications: number[] = [];
    const engine = new RoomEngine({
      config: parseRoomConfig({
        ROOM_MODE: "group",
        ROOM_NAME: "审批群聊",
        ROOM_SECRET: "grp-secret",
        JOIN_APPROVAL: "true",
      }),
      store,
      transports: ["ws", "http"],
      live: {
        deliverMessage: () => false,
        notifyPendingJoinsUpdated: (cnt) => notifications.push(cnt),
      },
    });

    // 并发首人加入：恰好 1 人成为创始群主，另一人必须进入待审批队列
    const [r1, r2] = await Promise.all([
      joinUser(engine, alice, { secret: "grp-secret", note: "我是 Alice" }),
      joinUser(engine, bob, { secret: "grp-secret", note: "我是 Bob\u0007\n想加群" }),
    ]);

    const owners = [r1, r2].filter((r): r is Exclude<typeof r, { status: "pending_approval" }> => !isPendingJoinResponse(r));
    const pendings = [r1, r2].filter(isPendingJoinResponse);
    expect(owners).toHaveLength(1);
    expect(pendings).toHaveLength(1);

    const ownerJoin = owners[0];
    const pendingJoin = pendings[0];
    const ownerUser = ownerJoin.fingerprint === alice.fpr ? alice : bob;
    const applicantUser = pendingJoin.fingerprint === alice.fpr ? alice : bob;

    expect(ownerJoin.room.members[0].role).toBe("owner");
    expect(ownerJoin.pending_join_count).toBeGreaterThanOrEqual(0);
    expect(notifications).toContain(1);

    // 严格零泄露校验：待审批响应不得携带 members / online / messages / room / 成员 token
    expect(pendingJoin.status).toBe("pending_approval");
    expect(pendingJoin.pending_token).toBeTruthy();
    expect("token" in pendingJoin).toBe(false);
    expect("room" in pendingJoin).toBe(false);
    expect("members" in pendingJoin).toBe(false);
    expect("online" in pendingJoin).toBe(false);
    expect("messages" in pendingJoin).toBe(false);
    expect(pendingJoin.note).not.toContain("\u0007");

    // pending_token 绝不可通过 authenticateToken，也不可用于任何成员或管理接口
    await expect(engine.authenticateToken(pendingJoin.pending_token)).rejects.toMatchObject({
      code: "bad_token",
      httpStatus: 401,
    });

    // 申请人查询自身状态 → pending
    const status1 = await engine.getJoinStatus(pendingJoin.pending_token);
    expect(status1.status).toBe("pending");
    expect("members" in status1).toBe(false);

    // 群主查看待审批列表（含 pq_anchor 预览）
    const pendingList = await engine.listPendingJoins(ownerUser.fpr);
    expect(pendingList.total).toBe(1);
    expect(pendingList.pending[0].fingerprint).toBe(applicantUser.fpr);

    // 群主批准 -> 申请人轮询得到 approved，随后走签名 auth 获取正式 token 入群（无需 ROOM_SECRET）
    const approved = await engine.approveJoin(ownerUser.fpr, applicantUser.fpr, {
      expectedRequestedAt: pendingList.pending[0].requested_at,
    });
    expect(approved.approved).toBe(true);
    expect(approved.pending_join_count).toBe(0);
    expect(approved.room_member_count).toBe(2);

    const status2 = await engine.getJoinStatus(pendingJoin.pending_token);
    expect(status2.status).toBe("approved");

    const applicantAuthed = await authUser(engine, applicantUser);
    expect(applicantAuthed.token).toBeTruthy();
    expect(applicantAuthed.room.members).toHaveLength(2);
    // 普通成员绝不能收到 pending_join_count
    expect(applicantAuthed.pending_join_count).toBeUndefined();
    const applicantSync = await engine.sync(applicantUser.fpr);
    expect(applicantSync.pending_join_count).toBeUndefined();

    // 群主仍收到 pending_join_count: 0
    const ownerSync = await engine.sync(ownerUser.fpr);
    expect(ownerSync.pending_join_count).toBe(0);
  });

  it("supports explicit ADMIN_FPRS bypass, reject + re-apply, cancel/withdraw, and maxMembers check on approve", async () => {
    const store = new MemoryRoomStore();
    const engine = new RoomEngine({
      config: parseRoomConfig({
        ROOM_MODE: "group",
        ROOM_NAME: "固定群主群",
        ROOM_SECRET: "fixed-sec",
        JOIN_APPROVAL: "true",
        ADMIN_FPRS: alice.fpr,
        MAX_MEMBERS: "2",
      }),
      store,
      transports: ["http"],
    });

    // 非 ADMIN_FPRS 的 Bob 即使第一个加入也必须进入待审批队列
    const bobPending = await joinUser(engine, bob, {
      secret: "fixed-sec",
      note: "first-non-admin",
      bundle: JSON.stringify({ edPk: "ed1", mldsaPk: "ml1" }),
    });
    expect(isPendingJoinResponse(bobPending)).toBe(true);
    if (!isPendingJoinResponse(bobPending)) return;

    // 固定群主 Alice 直接进入且角色为 owner，看到 pending_join_count=1
    const aliceJoin = await joinUser(engine, alice, { secret: "fixed-sec" });
    expect(isPendingJoinResponse(aliceJoin)).toBe(false);
    if (isPendingJoinResponse(aliceJoin)) return;
    expect(aliceJoin.room.members[0].role).toBe("owner");
    expect(aliceJoin.pending_join_count).toBe(1);

    // 拒绝 Bob（含理由）→ 状态立即变为 rejected，且无泄露
    await engine.rejectJoin(alice.fpr, bob.fpr, "暂不认识", {
      expectedRequestedAt: bobPending.requested_at,
    });
    const rejStatus = await engine.getJoinStatus(bobPending.pending_token);
    expect(rejStatus.status).toBe("rejected");
    expect(rejStatus.reason).toBe("暂不认识");

    // 拒绝后 Bob 带新签名重新申请 → 成功进入 pending，旧拒绝记录清除
    const bobReapply = await joinUser(engine, bob, { secret: "fixed-sec", note: "我是项目同事" });
    expect(isPendingJoinResponse(bobReapply)).toBe(true);
    if (!isPendingJoinResponse(bobReapply)) return;
    expect((await engine.getJoinStatus(bobReapply.pending_token)).status).toBe("pending");

    // Carol 也申请并主动撤回 → pending_token 立即失效
    const carolPending = await joinUser(engine, carol, { secret: "fixed-sec", note: "误点" });
    expect(isPendingJoinResponse(carolPending)).toBe(true);
    if (!isPendingJoinResponse(carolPending)) return;
    const cancelRes = await engine.cancelJoin(carolPending.pending_token);
    expect(cancelRes.cancelled).toBe(true);
    await expect(engine.getJoinStatus(carolPending.pending_token)).rejects.toMatchObject({ code: "bad_token" });

    // Dave 申请；先批准 Bob 使人数达到 MAX_MEMBERS=2，再批准 Dave 应报 room_full 409
    const davePending = await joinUser(engine, dave, { secret: "fixed-sec" });
    expect(isPendingJoinResponse(davePending)).toBe(true);
    if (!isPendingJoinResponse(davePending)) return;
    await engine.approveJoin(alice.fpr, bob.fpr, { expectedRequestedAt: bobReapply.requested_at });
    await expect(
      engine.approveJoin(alice.fpr, dave.fpr, { expectedRequestedAt: davePending.requested_at }),
    ).rejects.toMatchObject({
      code: "room_full",
      httpStatus: 409,
    });
  });

  it("enforces full role authority matrix, kicked disconnect, env-owner protection, and owner departure succession", async () => {
    const store = new MemoryRoomStore();
    const kickedFprs: Array<{ fpr: string; reason?: string }> = [];
    let lastRoom: RoomSnapshot | null = null;
    const engine = new RoomEngine({
      config: parseRoomConfig({
        ROOM_MODE: "group",
        ROOM_SECRET: "mx-sec",
        JOIN_APPROVAL: "true",
      }),
      store,
      transports: ["ws", "http"],
      live: {
        deliverMessage: () => false,
        disconnectMember: (fpr, reason) => kickedFprs.push({ fpr, reason }),
        broadcastRoomState: (room) => {
          lastRoom = room;
        },
      },
    });

    // Alice 成为创始群主
    const aJoin = await joinUser(engine, alice, { secret: "mx-sec" });
    expect(isPendingJoinResponse(aJoin)).toBe(false);

    // Bob, Carol, Dave 依次申请并由 Alice 批准
    for (const u of [bob, carol, dave]) {
      const p = await joinUser(engine, u, { secret: "mx-sec" });
      expect(isPendingJoinResponse(p)).toBe(true);
      if (!isPendingJoinResponse(p)) return;
      await engine.approveJoin(alice.fpr, u.fpr, { expectedRequestedAt: p.requested_at });
    }

    // 普通成员 Carol 无权访问任何管理接口
    await expect(engine.listPendingJoins(carol.fpr)).rejects.toMatchObject({ code: "forbidden", httpStatus: 403 });
    await expect(engine.kickMember(carol.fpr, dave.fpr)).rejects.toMatchObject({ code: "forbidden", httpStatus: 403 });
    await expect(engine.setMemberRole(carol.fpr, dave.fpr, "admin")).rejects.toMatchObject({
      code: "forbidden",
      httpStatus: 403,
    });

    // 群主提升 Bob 为管理员，不能对自己改角色或踢自己
    await expect(engine.setMemberRole(alice.fpr, alice.fpr, "member")).rejects.toMatchObject({
      code: "cannot_change_self_role",
    });
    await expect(engine.kickMember(alice.fpr, alice.fpr)).rejects.toMatchObject({ code: "cannot_kick_self" });
    const roleRes = await engine.setMemberRole(alice.fpr, bob.fpr, "admin");
    expect(roleRes.role).toBe("admin");

    // 管理员 Bob 可以踢普通成员 Dave，但不能踢群主 Alice 或任命角色
    await expect(engine.kickMember(bob.fpr, alice.fpr)).rejects.toMatchObject({ code: "forbidden", httpStatus: 403 });
    await expect(engine.setMemberRole(bob.fpr, carol.fpr, "admin")).rejects.toMatchObject({
      code: "forbidden",
      httpStatus: 403,
    });
    const daveAuthed = await authUser(engine, dave);
    await engine.kickMember(bob.fpr, dave.fpr);
    expect(kickedFprs).toContainEqual({ fpr: dave.fpr, reason: "kicked" });
    await expect(engine.authenticateToken(daveAuthed.token)).rejects.toMatchObject({ code: "bad_token" });

    // 群主 Alice 离开 → 自动继任给管理员 Bob（优先 admin 而非普通成员 Carol）
    await engine.leave(alice.fpr);
    const afterLeave = await engine.buildSnapshot();
    const bobAfter = afterLeave.room.members.find((m) => m.fingerprint === bob.fpr);
    const carolAfter = afterLeave.room.members.find((m) => m.fingerprint === carol.fpr);
    expect(bobAfter?.role).toBe("owner");
    expect(carolAfter?.role).toBe("member");
    expect(lastRoom).toBeTruthy();

    // 固定 ADMIN_FPRS 群主保护测试：任何人不可降级或踢出 ADMIN_FPRS
    const pinnedEngine = new RoomEngine({
      config: parseRoomConfig({
        ROOM_MODE: "group",
        ROOM_SECRET: "pin-sec",
        JOIN_APPROVAL: "true",
        ADMIN_FPRS: `${alice.fpr},${bob.fpr}`,
      }),
      store: new MemoryRoomStore(),
      transports: ["http"],
    });
    await joinUser(pinnedEngine, alice, { secret: "pin-sec" });
    await joinUser(pinnedEngine, bob, { secret: "pin-sec" });
    await expect(pinnedEngine.kickMember(alice.fpr, bob.fpr)).rejects.toMatchObject({
      code: "cannot_kick_env_owner",
      httpStatus: 403,
    });
    await expect(pinnedEngine.setMemberRole(alice.fpr, bob.fpr, "member")).rejects.toMatchObject({
      code: "cannot_demote_env_owner",
      httpStatus: 403,
    });
  });

  it("keeps sync_max_bytes <= 1,500,000 B even with full 64 pending join requests containing large bundles", async () => {
    const store = new MemoryRoomStore();
    const engine = new RoomEngine({
      config: parseRoomConfig({
        ROOM_MODE: "group",
        ROOM_SECRET: "bud-sec",
        JOIN_APPROVAL: "true",
      }),
      store,
      transports: ["http"],
    });
    await joinUser(engine, alice, { secret: "bud-sec" });

    // 填满待审批队列（携带大体积 bundle）
    const bigBundle = "B".repeat(50_000);
    for (let i = 0; i < 64; i++) {
      const fpr = i.toString(16).padStart(40, "0");
      await store.memberJoinOrPendingAtomic({
        member: { fingerprint: fpr, publicKey: `PK-${i}`, bundle: bigBundle, joinedAt: i, updatedAt: i },
        mode: "group",
        maxMembers: 128,
        joinApproval: true,
        isEnvOwner: false,
        hasEnvAdmins: false,
        pendingMeta: { displayName: `User ${i}`, note: `hi ${i}`, requestedAt: i, expiresAt: Date.now() + 60_000 },
        maxPending: 64,
        pendingTokenHash: `tok-${i}`,
        now: Date.now(),
      });
    }

    // 第 65 位申请人被 pending_full 拦截
    await expect(joinUser(engine, bob, { secret: "bud-sec" })).rejects.toMatchObject({
      code: "pending_full",
      httpStatus: 429,
    });

    // 群主 sync 只包含轻量 pending_join_count 整数，响应体远小于 1,500,000 B
    const syncRes = await engine.sync(alice.fpr);
    expect(syncRes.pending_join_count).toBe(64);
    expect(new TextEncoder().encode(JSON.stringify(syncRes)).byteLength).toBeLessThan(10_000);

    // 独立 admin/pending 列表不含 public_key / bundle 大正文
    const listRes = await engine.listPendingJoins(alice.fpr);
    expect(listRes.total).toBe(64);
    expect("public_key" in listRes.pending[0]).toBe(false);
    expect("bundle" in listRes.pending[0]).toBe(false);
    expect(new TextEncoder().encode(JSON.stringify(listRes)).byteLength).toBeLessThan(30_000);
  });

  it("AUDIT-P1-02: invalidates pending_token and never returns approved after kick, leave, or allowlist removal", async () => {
    let allowed = new Set<string>([alice.fpr, bob.fpr, carol.fpr]);
    const store = new MemoryRoomStore();
    const cfg = parseRoomConfig({
      ROOM_MODE: "group",
      ROOM_SECRET: "audit-sec",
      JOIN_APPROVAL: "true",
    });
    const engine = new RoomEngine({
      config: { ...cfg, allowedFprs: allowed },
      store,
      transports: ["http"],
    });
    await joinUser(engine, alice, { secret: "audit-sec" });

    // 1. Bob approved -> kicked -> old pending_token rejected with 401
    const bobPending = await joinUser(engine, bob, { secret: "audit-sec" });
    if (!isPendingJoinResponse(bobPending)) throw new Error("expected pending");
    await engine.approveJoin(alice.fpr, bob.fpr, { expectedRequestedAt: bobPending.requested_at });
    expect((await engine.getJoinStatus(bobPending.pending_token)).status).toBe("approved");
    await engine.kickMember(alice.fpr, bob.fpr);
    await expect(engine.getJoinStatus(bobPending.pending_token)).rejects.toMatchObject({
      code: "bad_token",
      httpStatus: 401,
    });

    // 2. Carol approved -> leaves -> old pending_token rejected with 401
    const carolPending = await joinUser(engine, carol, { secret: "audit-sec" });
    if (!isPendingJoinResponse(carolPending)) throw new Error("expected pending");
    await engine.approveJoin(alice.fpr, carol.fpr, { expectedRequestedAt: carolPending.requested_at });
    await engine.leave(carol.fpr);
    await expect(engine.getJoinStatus(carolPending.pending_token)).rejects.toMatchObject({
      code: "bad_token",
      httpStatus: 401,
    });

    // 3. Defense-in-depth in getJoinStatus: even if a stale approved decision & pending token remain in storage,
    //    missing member row or allowlist removal MUST return "expired", NEVER "approved"
    const bobPending2 = await joinUser(engine, bob, { secret: "audit-sec" });
    if (!isPendingJoinResponse(bobPending2)) throw new Error("expected pending");
    await engine.approveJoin(alice.fpr, bob.fpr, { expectedRequestedAt: bobPending2.requested_at });
    allowed.delete(bob.fpr);
    expect((await engine.getJoinStatus(bobPending2.pending_token)).status).toBe("expired");
  });

  it("P1-07/P1-08/P1-09/P2-04: single successor on allowlist pruning, atomic admin check, safe cancel, and zero-disclosure config errors", async () => {
    // P2-04: malformed config error never discloses input
    expect(() => parseRoomConfig({ ALLOWED_FPRS: "leak-probe-xyz" })).toThrow(/ALLOWED_FPRS 第 1 条配置无效/);
    try {
      parseRoomConfig({ ALLOWED_FPRS: "leak-probe-xyz" });
    } catch (err) {
      expect(String(err)).not.toContain("leak-probe-xyz");
    }

    // P1-07: owner (alice), earlier member (bob), later admin (carol) -> restrict allowlist to [bob, carol]
    let allowed = new Set<string>([alice.fpr, bob.fpr, carol.fpr]);
    const store = new MemoryRoomStore();
    const baseCfg = parseRoomConfig({ ROOM_MODE: "group", ROOM_SECRET: "s", JOIN_APPROVAL: "true" });
    const engine = new RoomEngine({
      config: { ...baseCfg, allowedFprs: allowed },
      store,
      transports: ["http"],
    });
    await joinUser(engine, alice, { secret: "s" });
    const pBob = await joinUser(engine, bob, { secret: "s" });
    if (!isPendingJoinResponse(pBob)) throw new Error("expected pending");
    await engine.approveJoin(alice.fpr, bob.fpr, { expectedRequestedAt: pBob.requested_at });
    const pCarol = await joinUser(engine, carol, { secret: "s" });
    if (!isPendingJoinResponse(pCarol)) throw new Error("expected pending");
    await engine.approveJoin(alice.fpr, carol.fpr, { expectedRequestedAt: pCarol.requested_at });
    await engine.setMemberRole(alice.fpr, carol.fpr, "admin");

    allowed.delete(alice.fpr);
    const snap1 = await engine.buildSnapshot();
    const snap2 = await engine.buildSnapshot();
    for (const snap of [snap1, snap2]) {
      const owners = snap.room.members.filter((m) => m.role === "owner").map((m) => m.fingerprint);
      expect(owners).toEqual([carol.fpr]);
      expect(snap.room.members.find((m) => m.fingerprint === bob.fpr)?.role).toBe("member");
    }

    // P1-08: delayed approval across demotion must fail with forbidden and leave pending intact
    allowed.add(alice.fpr);
    const store2 = new MemoryRoomStore();
    const eng2 = new RoomEngine({
      config: parseRoomConfig({ ROOM_MODE: "group", ROOM_SECRET: "s", JOIN_APPROVAL: "true" }),
      store: store2,
      transports: ["http"],
    });
    await joinUser(eng2, alice, { secret: "s" });
    const pb = await joinUser(eng2, bob, { secret: "s" });
    if (!isPendingJoinResponse(pb)) throw new Error("expected pending");
    await eng2.approveJoin(alice.fpr, bob.fpr, { expectedRequestedAt: pb.requested_at });
    await eng2.setMemberRole(alice.fpr, bob.fpr, "admin");
    const pc = await joinUser(eng2, carol, { secret: "s" });
    if (!isPendingJoinResponse(pc)) throw new Error("expected pending");

    let hit!: () => void;
    let release!: () => void;
    const hitP = new Promise<void>((r) => { hit = r; });
    const relP = new Promise<void>((r) => { release = r; });
    const orig = store2.pendingApproveAtomic.bind(store2);
    store2.pendingApproveAtomic = async (params) => {
      hit();
      await relP;
      return orig(params);
    };
    const delayed = eng2.approveJoin(bob.fpr, carol.fpr, { expectedRequestedAt: pc.requested_at });
    await hitP;
    await eng2.setMemberRole(alice.fpr, bob.fpr, "member");
    release();
    await expect(delayed).rejects.toMatchObject({ code: "forbidden" });
    expect((await eng2.getJoinStatus(pc.pending_token)).status).toBe("pending");
    expect(await store2.memberGet(carol.fpr)).toBeNull();

    // P1-09: cancel after approval returns already_approved and keeps decision/membership
    store2.pendingApproveAtomic = orig;
    await eng2.approveJoin(alice.fpr, carol.fpr, { expectedRequestedAt: pc.requested_at });
    await expect(eng2.cancelJoin(pc.pending_token)).rejects.toMatchObject({ code: "already_approved", httpStatus: 409 });
    expect((await eng2.getJoinStatus(pc.pending_token)).status).toBe("approved");
    expect(await store2.memberGet(carol.fpr)).not.toBeNull();
  });

  it("P1-06 & P1-08: normalizes duplicate stored owners when ADMIN_FPRS is empty and fails closed on missing/stale expected_requested_at", async () => {
    const dupStore = new MemoryRoomStore();
    await dupStore.memberJoinAtomic({ fingerprint: bob.fpr, publicKey: bob.pub, bundle: null, joinedAt: 20, updatedAt: 20, role: "owner" }, 10);
    await dupStore.memberJoinAtomic({ fingerprint: alice.fpr, publicKey: alice.pub, bundle: null, joinedAt: 10, updatedAt: 10, role: "owner" }, 10);
    await dupStore.memberJoinAtomic({ fingerprint: carol.fpr, publicKey: carol.pub, bundle: null, joinedAt: 30, updatedAt: 30, role: "member" }, 10);
    const dupEngine = new RoomEngine({
      config: { ...parseRoomConfig({ ROOM_MODE: "group", ROOM_SECRET: "s" }), adminFprs: new Set() },
      store: dupStore,
      transports: ["http"],
    });
    const dupSnap = await dupEngine.buildSnapshot();
    expect(dupSnap.room.members.find((m) => m.fingerprint === alice.fpr)?.role).toBe("owner");
    expect(dupSnap.room.members.find((m) => m.fingerprint === bob.fpr)?.role).toBe("admin");
    expect(dupSnap.room.members.find((m) => m.fingerprint === carol.fpr)?.role).toBe("member");

    let fixedNow = 1000;
    const revEngine = new RoomEngine({
      config: parseRoomConfig({ ROOM_MODE: "group", ROOM_SECRET: "s", JOIN_APPROVAL: "true" }),
      store: new MemoryRoomStore(),
      transports: ["http"],
      now: () => fixedNow,
    });
    await joinUser(revEngine, alice, { secret: "s" });
    const p1 = await joinUser(revEngine, bob, { secret: "s", note: "first" });
    if (!isPendingJoinResponse(p1)) throw new Error("expected pending");
    await expect(revEngine.approveJoin(alice.fpr, bob.fpr)).rejects.toMatchObject({ code: "pending_conflict", httpStatus: 409 });
    await expect(revEngine.rejectJoin(alice.fpr, bob.fpr, "no")).rejects.toMatchObject({ code: "pending_conflict", httpStatus: 409 });
    const p2 = await joinUser(revEngine, bob, { secret: "s", note: "second" });
    if (!isPendingJoinResponse(p2)) throw new Error("expected pending");
    expect(p2.requested_at).toBeGreaterThan(p1.requested_at);
    await expect(
      revEngine.approveJoin(alice.fpr, bob.fpr, { expectedRequestedAt: p1.requested_at }),
    ).rejects.toMatchObject({ code: "pending_conflict", httpStatus: 409 });
    await expect(
      revEngine.rejectJoin(alice.fpr, bob.fpr, "stale", { expectedRequestedAt: p1.requested_at }),
    ).rejects.toMatchObject({ code: "pending_conflict", httpStatus: 409 });
    const ok = await revEngine.approveJoin(alice.fpr, bob.fpr, { expectedRequestedAt: p2.requested_at });
    expect(ok.approved).toBe(true);
  });
});
