// AUTO-SYNCED from pigeon-room/core/src/memory-store.ts — DO NOT EDIT DIRECTLY; run "npm run sync:core" in pigeon-room/
// 内存存储实现（供单元测试和本地集成测试使用）
import type {
  MemberJoinResult,
  MemberUpdateResult,
  QueuedMessage,
  QueuePeekResult,
  QueuePushResult,
  RoomStore,
  StoredMember,
  WireMessage,
} from "./types.js";

const encoder = new TextEncoder();

function estimateWireBytes(msg: WireMessage): number {
  return encoder.encode(JSON.stringify(msg)).byteLength;
}

export class MemoryRoomStore implements RoomStore {
  private nonces = new Map<string, number>();
  private members = new Map<string, StoredMember>();
  private sessions = new Map<string, { fpr: string; createdAt: number }>();
  private presence = new Map<string, number>();
  private queue: QueuedMessage[] = [];
  private seq = 0;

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
    return m ? { ...m } : null;
  }

  async memberList(): Promise<StoredMember[]> {
    return [...this.members.values()]
      .sort((a, b) => a.joinedAt - b.joinedAt)
      .map((m) => ({ ...m }));
  }

  async memberJoinAtomic(member: Omit<StoredMember, "gen">, maxMembers: number): Promise<MemberJoinResult> {
    const existing = this.members.get(member.fingerprint);
    if (existing) {
      const updated: StoredMember = {
        ...existing,
        publicKey: member.publicKey,
        bundle: member.bundle ?? existing.bundle,
        updatedAt: member.updatedAt,
        gen: existing.gen + 1,
      };
      this.members.set(member.fingerprint, updated);
      return { status: "updated", member: { ...updated } };
    }
    if (this.members.size >= maxMembers) {
      return { status: "room_full" };
    }
    const inserted: StoredMember = { ...member, gen: 1 };
    this.members.set(member.fingerprint, inserted);
    return { status: "inserted", member: { ...inserted } };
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
      gen: existing.gen + 1,
    };
    this.members.set(fpr, updated);
    return { status: "updated", member: { ...updated } };
  }

  async memberDelete(fpr: string): Promise<void> {
    this.members.delete(fpr);
    this.presence.delete(fpr);
    this.queue = this.queue.filter((m) => m.toFpr !== fpr);
    for (const [hash, s] of this.sessions.entries()) {
      if (s.fpr === fpr) this.sessions.delete(hash);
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
    this.queue = this.queue.filter((m) => m.expiresAt >= now);
  }
}
