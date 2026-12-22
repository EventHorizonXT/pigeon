// AUTO-SYNCED from pigeon-room/core/src/memory-store.ts — DO NOT EDIT DIRECTLY; run "npm run sync:core" in pigeon-room/
// 内存存储实现（供单元测试和本地集成测试使用）
import type {
  ApprovePendingResult,
  MemberJoinOrPendingParams,
  MemberJoinOrPendingResult,
  MemberJoinResult,
  MemberKickResult,
  MemberRole,
  MemberRoleUpdateResult,
  MemberUpdateResult,
  ModerationPolicy,
  PendingCancelAtomicResult,
  PendingDecisionRecord,
  PendingJoinRecord,
  QueuedMessage,
  QueuePeekResult,
  QueuePushResult,
  RejectPendingResult,
  RoomStore,
  StoredMember,
  WireMessage,
} from "./types.js";

const encoder = new TextEncoder();

function estimateWireBytes(msg: WireMessage): number {
  return encoder.encode(JSON.stringify(msg)).byteLength;
}

function compareMemberOrder(a: StoredMember, b: StoredMember): number {
  if (a.joinedAt !== b.joinedAt) return a.joinedAt - b.joinedAt;
  return a.fingerprint < b.fingerprint ? -1 : a.fingerprint > b.fingerprint ? 1 : 0;
}

function effectiveRoleForPolicy(member: StoredMember, policy: ModerationPolicy): MemberRole {
  if (policy.mode !== "group") return "member";
  if (policy.fixedOwners !== null && policy.fixedOwners.length > 0) {
    if (policy.fixedOwners.includes(member.fingerprint)) return "owner";
    return member.role === "admin" ? "admin" : "member";
  }
  return member.role ?? "member";
}

function isActorAllowed(actorFpr: string, policy: ModerationPolicy): boolean {
  if (!policy.allowedFprs) return true;
  return policy.allowedFprs.includes(actorFpr);
}

function pickSuccessorFpr(members: StoredMember[]): string | null {
  if (members.length === 0) return null;
  if (members.some((m) => m.role === "owner")) return null;
  const sorted = [...members].sort(compareMemberOrder);
  const admin = sorted.find((m) => m.role === "admin");
  return (admin ?? sorted[0]).fingerprint;
}

export class MemoryRoomStore implements RoomStore {
  private nonces = new Map<string, number>();
  private members = new Map<string, StoredMember>();
  private sessions = new Map<string, { fpr: string; createdAt: number }>();
  private pendingJoins = new Map<string, PendingJoinRecord>();
  private pendingSessions = new Map<string, { fpr: string; expiresAt: number }>();
  private pendingDecisions = new Map<string, PendingDecisionRecord>();
  private presence = new Map<string, number>();
  private queue: QueuedMessage[] = [];
  private seq = 0;

  private clearPendingTokensForFpr(fpr: string): void {
    for (const [hash, s] of this.pendingSessions.entries()) {
      if (s.fpr === fpr) this.pendingSessions.delete(hash);
    }
  }

  private extendPendingTokensForFpr(fpr: string, expiresAt: number): void {
    for (const [hash, s] of this.pendingSessions.entries()) {
      if (s.fpr === fpr) this.pendingSessions.set(hash, { fpr, expiresAt });
    }
  }

  private purgePendingExpiredSync(now: number): void {
    for (const [fpr, p] of this.pendingJoins.entries()) {
      if (p.expiresAt < now) this.pendingJoins.delete(fpr);
    }
    for (const [hash, s] of this.pendingSessions.entries()) {
      if (s.expiresAt < now) this.pendingSessions.delete(hash);
    }
    for (const [fpr, d] of this.pendingDecisions.entries()) {
      if (d.expiresAt < now) this.pendingDecisions.delete(fpr);
    }
  }

  async noncePut(nonce: string, expiresAt: number): Promise<void> {
    this.nonces.set(nonce, expiresAt);
  }

  async nonceConsume(nonce: string, now: number): Promise<boolean> {
    const exp = this.nonces.get(nonce);
    if (exp === undefined) return false;
    this.nonces.delete(nonce);
    return exp >= now;
  }

  async memberGet(fpr: string): Promise<StoredMember | null> {
    const m = this.members.get(fpr);
    return m ? { ...m, role: m.role ?? "member" } : null;
  }

  async memberList(): Promise<StoredMember[]> {
    return [...this.members.values()]
      .sort(compareMemberOrder)
      .map((m) => ({ ...m, role: m.role ?? "member" }));
  }

  async memberJoinAtomic(
    member: Omit<StoredMember, "gen" | "role"> & { role?: MemberRole },
    maxMembers: number,
  ): Promise<MemberJoinResult> {
    const existing = this.members.get(member.fingerprint);
    if (existing) {
      const updated: StoredMember = {
        ...existing,
        publicKey: member.publicKey,
        bundle: member.bundle ?? existing.bundle,
        updatedAt: member.updatedAt,
        role: member.role === "owner" ? "owner" : (existing.role ?? "member"),
        gen: existing.gen + 1,
      };
      this.members.set(member.fingerprint, updated);
      this.pendingJoins.delete(member.fingerprint);
      this.pendingDecisions.delete(member.fingerprint);
      this.clearPendingTokensForFpr(member.fingerprint);
      return { status: "updated", member: { ...updated } };
    }
    if (this.members.size >= maxMembers) {
      return { status: "room_full" };
    }
    const inserted: StoredMember = {
      ...member,
      role: member.role ?? "member",
      gen: 1,
    };
    this.members.set(member.fingerprint, inserted);
    this.pendingJoins.delete(member.fingerprint);
    this.pendingDecisions.delete(member.fingerprint);
    this.clearPendingTokensForFpr(member.fingerprint);
    return { status: "inserted", member: { ...inserted } };
  }

  async memberJoinOrPendingAtomic(params: MemberJoinOrPendingParams): Promise<MemberJoinOrPendingResult> {
    const { member, mode, maxMembers, joinApproval, isEnvOwner, hasEnvAdmins, pendingMeta, maxPending, pendingTokenHash, now } =
      params;
    this.purgePendingExpiredSync(now);

    const existing = this.members.get(member.fingerprint);
    if (existing) {
      const updated: StoredMember = {
        ...existing,
        publicKey: member.publicKey,
        bundle: member.bundle ?? existing.bundle,
        updatedAt: member.updatedAt,
        role: isEnvOwner ? "owner" : (existing.role ?? "member"),
        gen: existing.gen + 1,
      };
      this.members.set(member.fingerprint, updated);
      this.pendingJoins.delete(member.fingerprint);
      this.pendingDecisions.delete(member.fingerprint);
      this.clearPendingTokensForFpr(member.fingerprint);
      return { status: "updated", member: { ...updated } };
    }

    if (this.members.size >= maxMembers) {
      return { status: "room_full" };
    }

    const isFoundingOwner = mode === "group" && !hasEnvAdmins && this.members.size === 0;
    const directAdmit = !joinApproval || isEnvOwner || isFoundingOwner;
    if (directAdmit) {
      const role: MemberRole = mode === "group" && (isEnvOwner || isFoundingOwner) ? "owner" : "member";
      const inserted: StoredMember = { ...member, role, gen: 1 };
      this.members.set(member.fingerprint, inserted);
      this.pendingJoins.delete(member.fingerprint);
      this.pendingDecisions.delete(member.fingerprint);
      this.clearPendingTokensForFpr(member.fingerprint);
      return { status: "inserted", member: { ...inserted } };
    }

    const prevPending = this.pendingJoins.get(member.fingerprint);
    if (!prevPending && this.pendingJoins.size >= maxPending) {
      return { status: "pending_full" };
    }
    const effectiveRequestedAt = prevPending
      ? Math.max(pendingMeta.requestedAt, prevPending.requestedAt + 1)
      : pendingMeta.requestedAt;

    const pending: PendingJoinRecord = {
      fingerprint: member.fingerprint,
      publicKey: member.publicKey,
      bundle: member.bundle,
      displayName: pendingMeta.displayName,
      note: pendingMeta.note,
      requestedAt: effectiveRequestedAt,
      expiresAt: pendingMeta.expiresAt,
    };
    this.pendingJoins.set(member.fingerprint, pending);
    this.pendingDecisions.delete(member.fingerprint);
    this.clearPendingTokensForFpr(member.fingerprint);
    this.pendingSessions.set(pendingTokenHash, { fpr: member.fingerprint, expiresAt: pending.expiresAt });
    return { status: "pending", pending: { ...pending } };
  }

  async memberUpdateIfExists(
    fpr: string,
    patch: { publicKey?: string; bundle?: string | null; updatedAt: number },
    expectedGen?: number,
  ): Promise<MemberUpdateResult> {
    const existing = this.members.get(fpr);
    if (!existing) return { status: "not_found" };
    if (expectedGen !== undefined && existing.gen !== expectedGen) {
      return { status: "conflict", member: { ...existing } };
    }
    const updated: StoredMember = {
      ...existing,
      publicKey: patch.publicKey ?? existing.publicKey,
      bundle: patch.bundle !== undefined ? patch.bundle : existing.bundle,
      updatedAt: patch.updatedAt,
      role: existing.role ?? "member",
      gen: existing.gen + 1,
    };
    this.members.set(fpr, updated);
    return { status: "updated", member: { ...updated } };
  }

  async memberSetRole(fpr: string, role: MemberRole): Promise<MemberUpdateResult> {
    const existing = this.members.get(fpr);
    if (!existing) return { status: "not_found" };
    const updated: StoredMember = { ...existing, role };
    this.members.set(fpr, updated);
    return { status: "updated", member: { ...updated } };
  }

  async memberSetRoleAtomic(params: {
    actorFpr: string;
    policy: ModerationPolicy;
    targetFpr: string;
    nextRole: "admin" | "member";
  }): Promise<MemberRoleUpdateResult> {
    const { actorFpr, policy, targetFpr, nextRole } = params;
    if (policy.mode !== "group" || !isActorAllowed(actorFpr, policy)) {
      return { status: "forbidden" };
    }
    if (nextRole !== "admin" && nextRole !== "member") {
      return { status: "bad_role" };
    }
    if (actorFpr === targetFpr) {
      return { status: "cannot_change_self_role" };
    }
    const actor = this.members.get(actorFpr);
    if (!actor) return { status: "not_member" };
    if (effectiveRoleForPolicy(actor, policy) !== "owner") {
      return { status: "forbidden" };
    }
    const target = this.members.get(targetFpr);
    if (!target) return { status: "unknown_member" };
    if (policy.fixedOwners !== null && policy.fixedOwners.includes(targetFpr)) {
      return { status: "cannot_demote_env_owner" };
    }
    if (effectiveRoleForPolicy(target, policy) === "owner") {
      return { status: "forbidden" };
    }
    const updated: StoredMember = { ...target, role: nextRole };
    this.members.set(targetFpr, updated);
    return { status: "updated", member: { ...updated } };
  }

  async memberKickAtomic(params: {
    actorFpr: string;
    policy: ModerationPolicy;
    targetFpr: string;
  }): Promise<MemberKickResult> {
    const { actorFpr, policy, targetFpr } = params;
    if (policy.mode !== "group" || !isActorAllowed(actorFpr, policy)) {
      return { status: "forbidden" };
    }
    if (actorFpr === targetFpr) {
      return { status: "cannot_kick_self" };
    }
    const actor = this.members.get(actorFpr);
    if (!actor) return { status: "not_member" };
    const actorRole = effectiveRoleForPolicy(actor, policy);
    if (actorRole !== "owner" && actorRole !== "admin") {
      return { status: "forbidden" };
    }
    const target = this.members.get(targetFpr);
    if (!target) return { status: "unknown_member" };
    if (policy.fixedOwners !== null && policy.fixedOwners.includes(targetFpr)) {
      return { status: "cannot_kick_env_owner" };
    }
    const targetRole = effectiveRoleForPolicy(target, policy);
    if (actorRole === "admin" && targetRole !== "member") {
      return { status: "forbidden" };
    }
    if (actorRole === "owner" && targetRole === "owner") {
      return { status: "forbidden" };
    }
    await this.memberDelete(targetFpr, {
      promoteSuccessor: policy.mode === "group" && policy.fixedOwners === null,
      fixedOwners: policy.fixedOwners,
    });
    return { status: "kicked" };
  }

  async reconcileOwners(policy: ModerationPolicy): Promise<StoredMember[]> {
    if (policy.mode !== "group") {
      for (const [fpr, m] of this.members.entries()) {
        if (m.role !== "member") this.members.set(fpr, { ...m, role: "member" });
      }
      return this.memberList();
    }
    if (policy.fixedOwners !== null && policy.fixedOwners.length > 0) {
      const fixedSet = new Set(policy.fixedOwners);
      for (const [fpr, m] of this.members.entries()) {
        if (fixedSet.has(fpr)) {
          if (m.role !== "owner") this.members.set(fpr, { ...m, role: "owner" });
        } else if (m.role === "owner") {
          this.members.set(fpr, { ...m, role: "member" });
        }
      }
      return this.memberList();
    }
    const all = [...this.members.values()].sort(compareMemberOrder);
    const existingOwners = all.filter((m) => m.role === "owner");
    if (existingOwners.length > 1) {
      // 无固定群主列表时仅保留唯一最早群主（同时间戳按指纹字典序），其余重复 owner 降为 admin
      for (const extra of existingOwners.slice(1)) {
        this.members.set(extra.fingerprint, { ...extra, role: "admin" });
      }
      return this.memberList();
    }
    if (existingOwners.length === 0) {
      const successor = pickSuccessorFpr(all);
      if (successor) {
        const target = this.members.get(successor);
        if (target) this.members.set(successor, { ...target, role: "owner" });
      }
    }
    return this.memberList();
  }

  async memberDelete(fpr: string, opts?: { promoteSuccessor?: boolean; fixedOwners?: string[] | null }): Promise<void> {
    this.members.delete(fpr);
    this.presence.delete(fpr);
    this.queue = this.queue.filter((m) => m.toFpr !== fpr);
    for (const [hash, s] of this.sessions.entries()) {
      if (s.fpr === fpr) this.sessions.delete(hash);
    }
    this.pendingJoins.delete(fpr);
    this.pendingDecisions.delete(fpr);
    this.clearPendingTokensForFpr(fpr);
    if (opts?.promoteSuccessor && !opts.fixedOwners) {
      const successor = pickSuccessorFpr([...this.members.values()]);
      if (successor) {
        const target = this.members.get(successor);
        if (target) this.members.set(successor, { ...target, role: "owner" });
      }
    }
  }

  async sessionPutIfMember(tokenHash: string, fpr: string, expectedGen: number, now: number): Promise<boolean> {
    const existing = this.members.get(fpr);
    if (!existing || existing.gen !== expectedGen) return false;
    this.sessions.set(tokenHash, { fpr, createdAt: now });
    return true;
  }

  async sessionGetFpr(tokenHash: string): Promise<string | null> {
    return this.sessions.get(tokenHash)?.fpr ?? null;
  }

  async pendingCount(now: number): Promise<number> {
    this.purgePendingExpiredSync(now);
    return this.pendingJoins.size;
  }

  async pendingList(now: number): Promise<PendingJoinRecord[]> {
    this.purgePendingExpiredSync(now);
    return [...this.pendingJoins.values()]
      .sort((a, b) => a.requestedAt - b.requestedAt)
      .map((p) => ({ ...p }));
  }

  async pendingGet(fpr: string, now: number): Promise<PendingJoinRecord | null> {
    this.purgePendingExpiredSync(now);
    const p = this.pendingJoins.get(fpr);
    return p ? { ...p } : null;
  }

  async pendingTokenGetFpr(tokenHash: string, now: number): Promise<string | null> {
    this.purgePendingExpiredSync(now);
    return this.pendingSessions.get(tokenHash)?.fpr ?? null;
  }

  async pendingDecisionGet(fpr: string, now: number): Promise<PendingDecisionRecord | null> {
    this.purgePendingExpiredSync(now);
    const d = this.pendingDecisions.get(fpr);
    return d ? { ...d } : null;
  }

  async pendingApproveAtomic(params: {
    actorFpr: string;
    policy: ModerationPolicy;
    targetFpr: string;
    expectedRequestedAt?: number;
    maxMembers: number;
    now: number;
    decisionExpiresAt: number;
  }): Promise<ApprovePendingResult> {
    this.purgePendingExpiredSync(params.now);
    if (params.policy.mode !== "group" || !isActorAllowed(params.actorFpr, params.policy)) {
      return { status: "forbidden" };
    }
    const actor = this.members.get(params.actorFpr);
    if (!actor) return { status: "not_member" };
    const actorRole = effectiveRoleForPolicy(actor, params.policy);
    if (actorRole !== "owner" && actorRole !== "admin") {
      return { status: "forbidden" };
    }
    const pending = this.pendingJoins.get(params.targetFpr);
    if (!pending) return { status: "not_found" };
    if (params.expectedRequestedAt !== undefined && pending.requestedAt !== params.expectedRequestedAt) {
      return { status: "conflict" };
    }
    const existing = this.members.get(params.targetFpr);
    if (!existing && this.members.size >= params.maxMembers) {
      return { status: "room_full" };
    }
    const member: StoredMember = existing
      ? {
          ...existing,
          publicKey: pending.publicKey,
          bundle: pending.bundle ?? existing.bundle,
          updatedAt: params.now,
          gen: existing.gen + 1,
        }
      : {
          fingerprint: pending.fingerprint,
          publicKey: pending.publicKey,
          bundle: pending.bundle,
          joinedAt: params.now,
          updatedAt: params.now,
          gen: 1,
          role: "member",
        };
    this.members.set(params.targetFpr, member);
    this.pendingJoins.delete(params.targetFpr);
    this.pendingDecisions.set(params.targetFpr, {
      fingerprint: params.targetFpr,
      status: "approved",
      reason: "",
      decidedAt: params.now,
      expiresAt: params.decisionExpiresAt,
    });
    this.extendPendingTokensForFpr(params.targetFpr, params.decisionExpiresAt);
    return { status: "approved", member: { ...member } };
  }

  async pendingRejectAtomic(params: {
    actorFpr: string;
    policy: ModerationPolicy;
    targetFpr: string;
    expectedRequestedAt?: number;
    reason: string;
    now: number;
    decisionExpiresAt: number;
  }): Promise<RejectPendingResult> {
    this.purgePendingExpiredSync(params.now);
    if (params.policy.mode !== "group" || !isActorAllowed(params.actorFpr, params.policy)) {
      return { status: "forbidden" };
    }
    const actor = this.members.get(params.actorFpr);
    if (!actor) return { status: "not_member" };
    const actorRole = effectiveRoleForPolicy(actor, params.policy);
    if (actorRole !== "owner" && actorRole !== "admin") {
      return { status: "forbidden" };
    }
    const pending = this.pendingJoins.get(params.targetFpr);
    if (!pending) return { status: "not_found" };
    if (params.expectedRequestedAt !== undefined && pending.requestedAt !== params.expectedRequestedAt) {
      return { status: "conflict" };
    }
    this.pendingJoins.delete(params.targetFpr);
    this.pendingDecisions.set(params.targetFpr, {
      fingerprint: params.targetFpr,
      status: "rejected",
      reason: params.reason,
      decidedAt: params.now,
      expiresAt: params.decisionExpiresAt,
    });
    this.extendPendingTokensForFpr(params.targetFpr, params.decisionExpiresAt);
    return { status: "rejected" };
  }

  async pendingCancelAtomic(params: { tokenHash: string; now: number }): Promise<PendingCancelAtomicResult> {
    this.purgePendingExpiredSync(params.now);
    const session = this.pendingSessions.get(params.tokenHash);
    if (!session) return { status: "bad_token" };
    const targetFpr = session.fpr;
    const pending = this.pendingJoins.get(targetFpr);
    if (pending) {
      this.pendingJoins.delete(targetFpr);
      this.pendingDecisions.delete(targetFpr);
      this.clearPendingTokensForFpr(targetFpr);
      return { status: "cancelled", fingerprint: targetFpr };
    }
    const decision = this.pendingDecisions.get(targetFpr);
    if (decision?.status === "approved") {
      return { status: "already_approved", fingerprint: targetFpr };
    }
    if (decision?.status === "rejected") {
      return { status: "already_rejected", fingerprint: targetFpr, reason: decision.reason || undefined };
    }
    if (this.members.has(targetFpr)) {
      return { status: "already_approved", fingerprint: targetFpr };
    }
    return { status: "not_found" };
  }

  async presenceTouch(fpr: string, expiresAt: number): Promise<void> {
    this.presence.set(fpr, expiresAt);
  }

  async presenceList(now: number): Promise<string[]> {
    const out: string[] = [];
    for (const [fpr, exp] of this.presence.entries()) {
      if (exp >= now) out.push(fpr);
      else this.presence.delete(fpr);
    }
    return out;
  }

  async queueCount(toFpr: string, now: number): Promise<number> {
    return this.queue.filter((m) => m.toFpr === toFpr && m.expiresAt >= now).length;
  }

  async queuePush(
    msg: Omit<QueuedMessage, "id">,
    maxQueue: number,
    now: number,
    maxQueueBytes = 16 * 1024 * 1024,
  ): Promise<QueuePushResult> {
    this.queue = this.queue.filter((m) => m.expiresAt >= now);
    const existing = this.queue.find(
      (m) => m.toFpr === msg.toFpr && m.fromFpr === msg.fromFpr && m.msgId === msg.msgId,
    );
    if (existing) {
      return { ok: true, id: existing.id, duplicate: true };
    }
    const mine = this.queue.filter((m) => m.toFpr === msg.toFpr);
    if (mine.length >= maxQueue) return { ok: false };
    const incomingBytes = encoder.encode(JSON.stringify(msg.blocks)).byteLength;
    const currentBytes = mine.reduce((acc, m) => acc + encoder.encode(JSON.stringify(m.blocks)).byteLength, 0);
    if (currentBytes + incomingBytes > maxQueueBytes) return { ok: false };
    const id = String(++this.seq);
    this.queue.push({ ...msg, id });
    return { ok: true, id };
  }

  async queuePeek(
    toFpr: string,
    maxBytes: number,
    now: number,
    opts?: { tombstoneOversized?: boolean },
  ): Promise<QueuePeekResult> {
    this.queue = this.queue.filter((m) => m.expiresAt >= now);
    const mine = this.queue.filter((m) => m.toFpr === toFpr);
    if (maxBytes <= 0) {
      return { messages: [], hasMore: mine.length > 0 };
    }
    const messages: WireMessage[] = [];
    let usedBytes = 0;
    let hasMore = false;
    for (let idx = 0; idx < mine.length; idx += 1) {
      const item = mine[idx];
      const wire: WireMessage = {
        queue_id: item.id,
        from: item.fromFpr,
        msg_id: item.msgId,
        blocks: item.blocks,
        created_at: item.createdAt,
      };
      const sz = estimateWireBytes(wire);
      if (usedBytes + sz > maxBytes) {
        if (messages.length === 0 && opts?.tombstoneOversized) {
          messages.push({
            queue_id: item.id,
            from: item.fromFpr,
            msg_id: item.msgId,
            blocks: [],
            created_at: item.createdAt,
            oversized: true,
            byte_size: sz,
          });
          hasMore = idx + 1 < mine.length;
        } else {
          hasMore = true;
        }
        break;
      }
      messages.push(wire);
      usedBytes += sz;
    }
    return { messages, hasMore };
  }

  async queueAck(toFpr: string, queueIds: string[]): Promise<number> {
    if (queueIds.length === 0) return 0;
    const idSet = new Set(queueIds.map(String));
    let removed = 0;
    this.queue = this.queue.filter((item) => {
      if (item.toFpr === toFpr && idSet.has(item.id)) {
        removed += 1;
        return false;
      }
      return true;
    });
    return removed;
  }

  async purgeExpired(now: number): Promise<void> {
    for (const [n, exp] of this.nonces.entries()) {
      if (exp < now) this.nonces.delete(n);
    }
    for (const [fpr, exp] of this.presence.entries()) {
      if (exp < now) this.presence.delete(fpr);
    }
    this.purgePendingExpiredSync(now);
    this.queue = this.queue.filter((m) => m.expiresAt >= now);
  }
}
