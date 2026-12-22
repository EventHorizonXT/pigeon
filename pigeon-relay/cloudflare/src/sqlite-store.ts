// Cloudflare Durable Object SQLite 存储层（accounts / groups / group_members / queue / sessions / nonces）
// 所有多步操作均在单次同步 JS 执行帧内完成，避免 await 间隙引发竞态。

export type SqlStorageValueLike = ArrayBuffer | string | number | null;

export interface SqlCursorLike<T extends Record<string, SqlStorageValueLike> = Record<string, SqlStorageValueLike>> {
  toArray(): T[];
  one(): T;
  [Symbol.iterator]?(): Iterator<T>;
}

export interface SqlStorageLike {
  exec<T extends Record<string, SqlStorageValueLike> = Record<string, SqlStorageValueLike>>(
    query: string,
    ...bindings: unknown[]
  ): SqlCursorLike<T>;
}

export interface AccountRow {
  fingerprint: string;
  publicKey: string;
  bundle: string | null;
  discoverable: boolean;
  updatedAt: number;
}

export interface GroupSnapshot {
  groupId: string;
  name: string;
  creator: string;
  members: string[];
}

export interface QueuedRelayRow {
  id: number;
  fromFpr: string;
  groupId: string | null;
  msgId: string;
  blocks: string[];
}

export interface DeliveredReceipt {
  fromFpr: string;
  to: string;
  msgId: string;
}

export type QueuePushResult =
  | { ok: true; id: number; duplicate: boolean }
  | { ok: false; reason: "queue_full" };

export type QueueBatchPushResult =
  | { ok: true; results: Array<{ toFpr: string; id: number; duplicate: boolean }> }
  | { ok: false; reason: "queue_full"; fullRecipient: string };

const encoder = new TextEncoder();

/** 幂等 Schema 迁移（v1） */
export function migrateRelaySchema(sql: SqlStorageLike): void {
  sql.exec(`
    CREATE TABLE IF NOT EXISTS _relay_schema_migrations (
      id INTEGER PRIMARY KEY,
      applied_at INTEGER NOT NULL
    )
  `);

  const row = sql
    .exec<{ version: number }>("SELECT COALESCE(MAX(id), 0) AS version FROM _relay_schema_migrations")
    .one();
  const currentVersion = Number(row?.version ?? 0);

  if (currentVersion < 1) {
    sql.exec(`
      CREATE TABLE IF NOT EXISTS accounts (
        fingerprint TEXT PRIMARY KEY,
        public_key TEXT NOT NULL,
        bundle TEXT,
        created_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS groups (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        creator TEXT NOT NULL,
        created_at INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS group_members (
        group_id TEXT NOT NULL,
        fingerprint TEXT NOT NULL,
        PRIMARY KEY (group_id, fingerprint)
      );
      CREATE INDEX IF NOT EXISTS idx_group_members_fpr ON group_members(fingerprint);

      CREATE TABLE IF NOT EXISTS queue (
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
      CREATE INDEX IF NOT EXISTS idx_queue_to ON queue(to_fpr, id);
      CREATE INDEX IF NOT EXISTS idx_queue_exp ON queue(expires_at);
      CREATE UNIQUE INDEX IF NOT EXISTS idx_queue_dedup ON queue(to_fpr, from_fpr, msg_id);

      CREATE TABLE IF NOT EXISTS sessions (
        token_hash TEXT PRIMARY KEY,
        fingerprint TEXT NOT NULL,
        created_at INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_sessions_fpr ON sessions(fingerprint);

      CREATE TABLE IF NOT EXISTS nonces (
        nonce TEXT PRIMARY KEY,
        expires_at INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_nonces_exp ON nonces(expires_at);
    `);
    sql.exec("INSERT INTO _relay_schema_migrations (id, applied_at) VALUES (1, ?)", Date.now());
  }

  if (currentVersion < 2) {
    const cols = sql.exec<{ name: string }>("PRAGMA table_info(accounts)").toArray();
    const hasDiscoverable = cols.some((c) => c.name === "discoverable");
    if (!hasDiscoverable) {
      sql.exec("ALTER TABLE accounts ADD COLUMN discoverable INTEGER NOT NULL DEFAULT 1");
    }
    sql.exec("INSERT INTO _relay_schema_migrations (id, applied_at) VALUES (2, ?)", Date.now());
  }

  if (currentVersion < 3) {
    const cols = sql.exec<{ name: string }>("PRAGMA table_info(queue)").toArray();
    const hasNotifySender = cols.some((c) => c.name === "notify_sender");
    if (!hasNotifySender) {
      sql.exec("ALTER TABLE queue ADD COLUMN notify_sender INTEGER NOT NULL DEFAULT 0");
    }
    sql.exec("INSERT INTO _relay_schema_migrations (id, applied_at) VALUES (3, ?)", Date.now());
  }
}

export class RelaySqliteStore {
  constructor(
    private readonly sql: SqlStorageLike,
    private readonly transactionSyncFn?: <T>(fn: () => T) => T,
  ) {}

  private runTransactionSync<T>(fn: () => T): T {
    return this.transactionSyncFn ? this.transactionSyncFn(fn) : fn();
  }

  // ---------- 挑战 Nonce ----------

  noncePut(nonce: string, expiresAt: number): void {
    this.sql.exec("INSERT OR REPLACE INTO nonces (nonce, expires_at) VALUES (?, ?)", nonce, expiresAt);
  }

  nonceConsume(nonce: string, now: number): boolean {
    if (!nonce) return false;
    const rows = this.sql
      .exec<{ expires_at: number }>("SELECT expires_at FROM nonces WHERE nonce = ?", nonce)
      .toArray();
    if (rows.length === 0) return false;
    this.sql.exec("DELETE FROM nonces WHERE nonce = ?", nonce);
    return Number(rows[0].expires_at) >= now;
  }

  // ---------- 账号 ----------

  accountGet(fpr: string): string | null {
    const rows = this.sql
      .exec<{ public_key: string }>("SELECT public_key FROM accounts WHERE fingerprint = ?", fpr)
      .toArray();
    return rows.length > 0 ? rows[0].public_key : null;
  }

  accountGetFull(fpr: string): AccountRow | null {
    const rows = this.sql
      .exec<{ fingerprint: string; public_key: string; bundle: string | null; discoverable: number; updated_at: number }>(
        "SELECT fingerprint, public_key, bundle, discoverable, updated_at FROM accounts WHERE fingerprint = ?",
        fpr,
      )
      .toArray();
    if (rows.length === 0) return null;
    return {
      fingerprint: rows[0].fingerprint,
      publicKey: rows[0].public_key,
      bundle: rows[0].bundle ?? null,
      discoverable: Number(rows[0].discoverable ?? 1) !== 0,
      updatedAt: Number(rows[0].updated_at ?? 0),
    };
  }

  accountGetDiscoverable(fpr: string): boolean | null {
    const rows = this.sql
      .exec<{ discoverable: number }>("SELECT discoverable FROM accounts WHERE fingerprint = ?", fpr)
      .toArray();
    if (rows.length === 0) return null;
    return Number(rows[0].discoverable ?? 1) !== 0;
  }

  accountSetDiscoverable(fpr: string, discoverable: boolean, now: number): boolean {
    const exists = this.sql
      .exec<{ fingerprint: string }>("SELECT fingerprint FROM accounts WHERE fingerprint = ?", fpr)
      .toArray();
    if (exists.length === 0) return false;
    this.sql.exec(
      "UPDATE accounts SET discoverable = ?, updated_at = ? WHERE fingerprint = ?",
      discoverable ? 1 : 0,
      now,
      fpr,
    );
    return true;
  }

  accountListDiscoverable(): AccountRow[] {
    return this.sql
      .exec<{ fingerprint: string; public_key: string; bundle: string | null; discoverable: number; updated_at: number }>(
        "SELECT fingerprint, public_key, bundle, discoverable, updated_at FROM accounts WHERE discoverable = 1 ORDER BY fingerprint ASC",
      )
      .toArray()
      .map((r) => ({
        fingerprint: r.fingerprint,
        publicKey: r.public_key,
        bundle: r.bundle ?? null,
        discoverable: Number(r.discoverable ?? 1) !== 0,
        updatedAt: Number(r.updated_at ?? 0),
      }));
  }

  accountUpsert(
    fpr: string,
    publicKey: string,
    bundle: string | null,
    now: number,
    discoverable?: boolean,
  ): void {
    const existing = this.accountGet(fpr);
    const insertDiscoverable = discoverable === false ? 0 : 1;
    if (discoverable !== undefined) {
      this.sql.exec(
        `INSERT INTO accounts (fingerprint, public_key, bundle, discoverable, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?)
         ON CONFLICT(fingerprint) DO UPDATE SET
           public_key = excluded.public_key,
           bundle = excluded.bundle,
           discoverable = excluded.discoverable,
           updated_at = excluded.updated_at`,
        fpr,
        publicKey,
        bundle,
        insertDiscoverable,
        now,
        now,
      );
    } else {
      this.sql.exec(
        `INSERT INTO accounts (fingerprint, public_key, bundle, discoverable, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?)
         ON CONFLICT(fingerprint) DO UPDATE SET
           public_key = excluded.public_key,
           bundle = excluded.bundle,
           updated_at = excluded.updated_at`,
        fpr,
        publicKey,
        bundle,
        insertDiscoverable,
        now,
        now,
      );
    }
    if (existing !== null && existing !== publicKey) {
      this.sql.exec("DELETE FROM sessions WHERE fingerprint = ?", fpr);
    }
  }

  accountUpdateBundle(fpr: string, bundle: string | null, now: number): void {
    this.sql.exec("UPDATE accounts SET bundle = ?, updated_at = ? WHERE fingerprint = ?", bundle, now, fpr);
  }

  // ---------- 群组 ----------

  groupCreate(id: string, name: string, creator: string, members: string[], now: number): void {
    this.sql.exec(
      "INSERT INTO groups (id, name, creator, created_at) VALUES (?, ?, ?, ?)",
      id,
      name,
      creator,
      now,
    );
    for (const m of members) {
      this.sql.exec("INSERT OR IGNORE INTO group_members (group_id, fingerprint) VALUES (?, ?)", id, m);
    }
  }

  groupGet(id: string): { name: string; creator: string } | null {
    const rows = this.sql
      .exec<{ name: string; creator: string }>("SELECT name, creator FROM groups WHERE id = ?", id)
      .toArray();
    if (rows.length === 0) return null;
    return { name: rows[0].name, creator: rows[0].creator };
  }

  groupMembers(id: string): string[] {
    return this.sql
      .exec<{ fingerprint: string }>(
        "SELECT fingerprint FROM group_members WHERE group_id = ? ORDER BY fingerprint ASC",
        id,
      )
      .toArray()
      .map((r) => r.fingerprint);
  }

  groupMemberAdd(id: string, fpr: string): void {
    this.sql.exec("INSERT OR IGNORE INTO group_members (group_id, fingerprint) VALUES (?, ?)", id, fpr);
  }

  /** 移除成员并在群为空时清理群元数据，返回剩余成员列表 */
  groupMemberRemove(id: string, fpr: string): string[] {
    this.sql.exec("DELETE FROM group_members WHERE group_id = ? AND fingerprint = ?", id, fpr);
    const remaining = this.groupMembers(id);
    if (remaining.length === 0) {
      this.sql.exec("DELETE FROM groups WHERE id = ?", id);
    }
    return remaining;
  }

  groupsForMember(fpr: string): GroupSnapshot[] {
    const rows = this.sql
      .exec<{ id: string; name: string; creator: string }>(
        `SELECT g.id, g.name, g.creator
         FROM groups g
         INNER JOIN group_members gm ON gm.group_id = g.id
         WHERE gm.fingerprint = ?
         ORDER BY g.created_at ASC, g.id ASC`,
        fpr,
      )
      .toArray();
    return rows.map((r) => ({
      groupId: r.id,
      name: r.name,
      creator: r.creator,
      members: this.groupMembers(r.id),
    }));
  }

  // ---------- 离线与在途消息队列 ----------

  queueCount(toFpr: string, now: number): number {
    const row = this.sql
      .exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM queue WHERE to_fpr = ? AND expires_at >= ?", toFpr, now)
      .one();
    return Number(row?.cnt ?? 0);
  }

  queueHasBetween(toFpr: string, afterId: number, beforeId: number, now: number): boolean {
    if (beforeId <= afterId + 1) return false;
    const rows = this.sql
      .exec<{ present: number }>(
        "SELECT 1 AS present FROM queue WHERE to_fpr = ? AND expires_at >= ? AND id > ? AND id < ? LIMIT 1",
        toFpr,
        now,
        afterId,
        beforeId,
      )
      .toArray();
    return rows.length > 0;
  }

  queuePush(
    item: {
      toFpr: string;
      fromFpr: string;
      groupId: string | null;
      msgId: string;
      blocks: string[];
      createdAt: number;
      expiresAt: number;
    },
    limits: { queueMax: number; maxQueueBytesPerRecipient: number },
    now: number,
  ): QueuePushResult {
    // 先清理该接收者已过期记录，避免过期条目误占配额
    this.sql.exec("DELETE FROM queue WHERE to_fpr = ? AND expires_at < ?", item.toFpr, now);

    // 幂等去重 (to_fpr, from_fpr, msg_id)
    const existing = this.sql
      .exec<{ id: number }>(
        "SELECT id FROM queue WHERE to_fpr = ? AND from_fpr = ? AND msg_id = ?",
        item.toFpr,
        item.fromFpr,
        item.msgId,
      )
      .toArray();
    if (existing.length > 0) {
      return { ok: true, id: Number(existing[0].id), duplicate: true };
    }

    const blocksJson = JSON.stringify(item.blocks);
    const byteSize = encoder.encode(blocksJson).byteLength;
    const stats = this.sql
      .exec<{ cnt: number; total_bytes: number }>(
        "SELECT COUNT(*) AS cnt, COALESCE(SUM(byte_size), 0) AS total_bytes FROM queue WHERE to_fpr = ? AND expires_at >= ?",
        item.toFpr,
        now,
      )
      .one();

    const currentCount = Number(stats?.cnt ?? 0);
    const currentBytes = Number(stats?.total_bytes ?? 0);
    if (currentCount >= limits.queueMax || currentBytes + byteSize > limits.maxQueueBytesPerRecipient) {
      return { ok: false, reason: "queue_full" };
    }

    this.sql.exec(
      `INSERT INTO queue (to_fpr, from_fpr, group_id, msg_id, blocks, byte_size, created_at, expires_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      item.toFpr,
      item.fromFpr,
      item.groupId,
      item.msgId,
      blocksJson,
      byteSize,
      item.createdAt,
      item.expiresAt,
    );

    const inserted = this.sql
      .exec<{ id: number }>(
        "SELECT id FROM queue WHERE to_fpr = ? AND from_fpr = ? AND msg_id = ?",
        item.toFpr,
        item.fromFpr,
        item.msgId,
      )
      .one();
    return { ok: true, id: Number(inserted.id), duplicate: false };
  }

  /**
   * 原子批量入队（供群聊投递使用）：
   * 在单个同步 SQLite 事务内完成全部收件人的过期清理、去重、配额预检与插入；
   * 若任意一个收件人触发 queue_full 或抛出异常，则零落库、全批原子回滚。
   */
  queuePushBatchAtomic(
    items: Array<{
      toFpr: string;
      fromFpr: string;
      groupId: string | null;
      msgId: string;
      blocks: string[];
      createdAt: number;
      expiresAt: number;
    }>,
    limits: { queueMax: number; maxQueueBytesPerRecipient: number },
    now: number,
  ): QueueBatchPushResult {
    if (items.length === 0) {
      return { ok: true, results: [] };
    }
    const dedupedItems: typeof items = [];
    const seenRecipients = new Set<string>();
    for (const item of items) {
      if (seenRecipients.has(item.toFpr)) continue;
      seenRecipients.add(item.toFpr);
      dedupedItems.push(item);
    }

    return this.runTransactionSync(() => {
      const plans: Array<
        | { kind: "duplicate"; toFpr: string; id: number }
        | { kind: "insert"; item: (typeof dedupedItems)[number]; blocksJson: string; byteSize: number }
      > = [];

      // 阶段 1：先清理过期并完成所有收件人的去重与配额预检（绝不在预检阶段写入新行）
      for (const item of dedupedItems) {
        this.sql.exec("DELETE FROM queue WHERE to_fpr = ? AND expires_at < ?", item.toFpr, now);
        const existing = this.sql
          .exec<{ id: number }>(
            "SELECT id FROM queue WHERE to_fpr = ? AND from_fpr = ? AND msg_id = ?",
            item.toFpr,
            item.fromFpr,
            item.msgId,
          )
          .toArray();
        if (existing.length > 0) {
          plans.push({ kind: "duplicate", toFpr: item.toFpr, id: Number(existing[0].id) });
          continue;
        }
        const blocksJson = JSON.stringify(item.blocks);
        const byteSize = encoder.encode(blocksJson).byteLength;
        const stats = this.sql
          .exec<{ cnt: number; total_bytes: number }>(
            "SELECT COUNT(*) AS cnt, COALESCE(SUM(byte_size), 0) AS total_bytes FROM queue WHERE to_fpr = ? AND expires_at >= ?",
            item.toFpr,
            now,
          )
          .one();
        const currentCount = Number(stats?.cnt ?? 0);
        const currentBytes = Number(stats?.total_bytes ?? 0);
        if (currentCount >= limits.queueMax || currentBytes + byteSize > limits.maxQueueBytesPerRecipient) {
          return { ok: false, reason: "queue_full", fullRecipient: item.toFpr };
        }
        plans.push({ kind: "insert", item, blocksJson, byteSize });
      }

      // 阶段 2：全员预检通过后在同一事务内一次性插入
      const results: Array<{ toFpr: string; id: number; duplicate: boolean }> = [];
      for (const plan of plans) {
        if (plan.kind === "duplicate") {
          results.push({ toFpr: plan.toFpr, id: plan.id, duplicate: true });
          continue;
        }
        this.sql.exec(
          `INSERT INTO queue (to_fpr, from_fpr, group_id, msg_id, blocks, byte_size, created_at, expires_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
          plan.item.toFpr,
          plan.item.fromFpr,
          plan.item.groupId,
          plan.item.msgId,
          plan.blocksJson,
          plan.byteSize,
          plan.item.createdAt,
          plan.item.expiresAt,
        );
        const inserted = this.sql
          .exec<{ id: number }>(
            "SELECT id FROM queue WHERE to_fpr = ? AND from_fpr = ? AND msg_id = ?",
            plan.item.toFpr,
            plan.item.fromFpr,
            plan.item.msgId,
          )
          .one();
        results.push({ toFpr: plan.item.toFpr, id: Number(inserted.id), duplicate: false });
      }
      return { ok: true, results };
    });
  }

  /** 查询给定队列 ID 中当前仍存在且未过期的记录，用于回收在途窗口中已过期的槽位 */
  queueExistingIds(toFpr: string, ids: number[], now: number): Set<number> {
    const valid = [...new Set(ids.filter((id) => Number.isSafeInteger(id) && id > 0))];
    const live = new Set<number>();
    if (valid.length === 0) return live;
    const CHUNK = 64;
    for (let i = 0; i < valid.length; i += CHUNK) {
      const slice = valid.slice(i, i + CHUNK);
      const placeholders = slice.map(() => "?").join(", ");
      const rows = this.sql
        .exec<{ id: number }>(
          `SELECT id FROM queue WHERE to_fpr = ? AND expires_at >= ? AND id IN (${placeholders})`,
          toFpr,
          now,
          ...slice,
        )
        .toArray();
      for (const r of rows) live.add(Number(r.id));
    }
    return live;
  }

  queuePeekAfter(toFpr: string, afterId: number, limit: number, now: number): QueuedRelayRow[] {
    const cap = Math.max(1, Math.min(256, Math.floor(limit)));
    const rows = this.sql
      .exec<{ id: number; from_fpr: string; group_id: string | null; msg_id: string; blocks: string }>(
        `SELECT id, from_fpr, group_id, msg_id, blocks
         FROM queue
         WHERE to_fpr = ? AND expires_at >= ? AND id > ?
         ORDER BY id ASC
         LIMIT ?`,
        toFpr,
        now,
        afterId,
        cap,
      )
      .toArray();

    return rows.map((r) => {
      let blocks: string[] = [];
      try {
        const parsed = JSON.parse(r.blocks);
        if (Array.isArray(parsed)) blocks = parsed.filter((x): x is string => typeof x === "string");
      } catch {
        blocks = [];
      }
      return {
        id: Number(r.id),
        fromFpr: r.from_fpr,
        groupId: r.group_id ?? null,
        msgId: r.msg_id,
        blocks,
      };
    });
  }

  queueAck(toFpr: string, ids: number[], now = Date.now()): number {
    return this.queueAckWithReceipts(toFpr, ids, now).deleted;
  }

  /** 标记该批已返回 queued=true 的队列行在最终被接收方确认后向在线发送方回推 delivered 回执 */
  queueMarkNotifySender(ids: number[]): void {
    const valid = [...new Set(ids.filter((id) => Number.isSafeInteger(id) && id > 0))];
    if (valid.length === 0) return;
    this.runTransactionSync(() => {
      const CHUNK = 64;
      for (let i = 0; i < valid.length; i += CHUNK) {
        const slice = valid.slice(i, i + CHUNK);
        const placeholders = slice.map(() => "?").join(", ");
        this.sql.exec(`UPDATE queue SET notify_sender = 1 WHERE id IN (${placeholders})`, ...slice);
      }
    });
  }

  /** 删除已确认队列项并在同一事务内计算可回推给发送方的送达回执（仅针对 queued=true 入队的消息：私聊即时回推，群聊待全员确认后回推） */
  queueAckWithReceipts(
    toFpr: string,
    ids: number[],
    now = Date.now(),
  ): { deleted: number; delivered: DeliveredReceipt[] } {
    if (ids.length === 0) return { deleted: 0, delivered: [] };
    return this.runTransactionSync(() => {
      const seen = new Set<number>();
      let deleted = 0;
      const ackedRows: Array<{ fromFpr: string; groupId: string | null; msgId: string; notifySender: boolean }> = [];
      for (const rawId of ids) {
        if (!Number.isSafeInteger(rawId) || rawId <= 0 || seen.has(rawId)) continue;
        seen.add(rawId);
        const rows = this.sql
          .exec<{ from_fpr: string; group_id: string | null; msg_id: string; notify_sender: number }>(
            "SELECT from_fpr, group_id, msg_id, notify_sender FROM queue WHERE to_fpr = ? AND id = ?",
            toFpr,
            rawId,
          )
          .toArray();
        if (rows.length > 0) {
          this.sql.exec("DELETE FROM queue WHERE to_fpr = ? AND id = ?", toFpr, rawId);
          deleted += 1;
          ackedRows.push({
            fromFpr: rows[0].from_fpr,
            groupId: rows[0].group_id ?? null,
            msgId: rows[0].msg_id,
            notifySender: Number(rows[0].notify_sender ?? 0) !== 0,
          });
        }
      }

      const delivered: DeliveredReceipt[] = [];
      const emitted = new Set<string>();
      for (const row of ackedRows) {
        if (!row.notifySender) continue;
        const to = row.groupId ?? toFpr;
        const key = `${row.fromFpr}|${to}|${row.msgId}`;
        if (emitted.has(key)) continue;
        if (row.groupId !== null) {
          const remaining = this.sql
            .exec<{ present: number }>(
              "SELECT 1 AS present FROM queue WHERE from_fpr = ? AND group_id = ? AND msg_id = ? AND expires_at >= ? LIMIT 1",
              row.fromFpr,
              row.groupId,
              row.msgId,
              now,
            )
            .toArray();
          if (remaining.length > 0) continue;
        }
        emitted.add(key);
        delivered.push({ fromFpr: row.fromFpr, to, msgId: row.msgId });
      }
      return { deleted, delivered };
    });
  }

  // ---------- 会话令牌（仅存 SHA-256 哈希） ----------

  sessionPut(tokenHash: string, fpr: string, now: number): void {
    this.sql.exec(
      "INSERT OR REPLACE INTO sessions (token_hash, fingerprint, created_at) VALUES (?, ?, ?)",
      tokenHash,
      fpr,
      now,
    );
  }

  sessionGetFpr(tokenHash: string): string | null {
    if (!tokenHash) return null;
    const rows = this.sql
      .exec<{ fingerprint: string }>("SELECT fingerprint FROM sessions WHERE token_hash = ?", tokenHash)
      .toArray();
    return rows.length > 0 ? rows[0].fingerprint : null;
  }

  sessionDelete(tokenHash: string): number {
    const exists = this.sql
      .exec<{ token_hash: string }>("SELECT token_hash FROM sessions WHERE token_hash = ?", tokenHash)
      .toArray();
    if (exists.length === 0) return 0;
    this.sql.exec("DELETE FROM sessions WHERE token_hash = ?", tokenHash);
    return 1;
  }

  sessionDeleteForFpr(fpr: string): number {
    const cnt = this.sql
      .exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM sessions WHERE fingerprint = ?", fpr)
      .one();
    const total = Number(cnt?.cnt ?? 0);
    if (total > 0) {
      this.sql.exec("DELETE FROM sessions WHERE fingerprint = ?", fpr);
    }
    return total;
  }

  // ---------- 定时清理 ----------

  purgeExpired(now: number): void {
    this.sql.exec("DELETE FROM queue WHERE expires_at < ?", now);
    this.sql.exec("DELETE FROM nonces WHERE expires_at < ?", now);
  }

  hasExpiringRecords(): boolean {
    const q = this.sql.exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM queue").one();
    if (Number(q?.cnt ?? 0) > 0) return true;
    const n = this.sql.exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM nonces").one();
    return Number(n?.cnt ?? 0) > 0;
  }
}
