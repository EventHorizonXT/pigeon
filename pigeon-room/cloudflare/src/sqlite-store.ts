// Cloudflare Durable Object SQLite 存储适配（实现 @pigeon/room-core 的 RoomStore）
// 所有多步读写均在单次同步 JS 执行帧内完成，杜绝 await 间隙引发的并发竞态。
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
} from "./core/index.js";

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

const encoder = new TextEncoder();

/** 初始化与版本化迁移（DO SQLite 不支持 PRAGMA user_version，使用 _sql_schema_migrations） */
export function migrateRoomSchema(sql: SqlStorageLike): void {
  sql.exec(`
    CREATE TABLE IF NOT EXISTS _sql_schema_migrations (
      id INTEGER PRIMARY KEY,
      applied_at INTEGER NOT NULL
    )
  `);

  const row = sql
    .exec<{ version: number }>("SELECT COALESCE(MAX(id), 0) AS version FROM _sql_schema_migrations")
    .one();
  const currentVersion = Number(row?.version ?? 0);

  if (currentVersion < 1) {
    sql.exec(`
      CREATE TABLE IF NOT EXISTS nonces (
        nonce TEXT PRIMARY KEY,
        expires_at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS members (
        fingerprint TEXT PRIMARY KEY,
        public_key TEXT NOT NULL,
        bundle TEXT,
        joined_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL,
        gen INTEGER NOT NULL DEFAULT 1,
        role TEXT NOT NULL DEFAULT 'member'
      );
      CREATE TABLE IF NOT EXISTS pending_joins (
        fingerprint TEXT PRIMARY KEY,
        public_key TEXT NOT NULL,
        bundle TEXT,
        display_name TEXT NOT NULL DEFAULT '',
        note TEXT NOT NULL DEFAULT '',
        requested_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS pending_decisions (
        fingerprint TEXT PRIMARY KEY,
        status TEXT NOT NULL,
        reason TEXT NOT NULL DEFAULT '',
        decided_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS pending_sessions (
        token_hash TEXT PRIMARY KEY,
        fingerprint TEXT NOT NULL,
        expires_at INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_pending_sessions_fpr ON pending_sessions(fingerprint);
      CREATE TABLE IF NOT EXISTS sessions (
        token_hash TEXT PRIMARY KEY,
        fingerprint TEXT NOT NULL,
        created_at INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_sessions_fpr ON sessions(fingerprint);
      CREATE TABLE IF NOT EXISTS presence (
        fingerprint TEXT PRIMARY KEY,
        expires_at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS queue (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        to_fpr TEXT NOT NULL,
        from_fpr TEXT NOT NULL,
        msg_id TEXT NOT NULL,
        blocks TEXT NOT NULL,
        byte_size INTEGER NOT NULL DEFAULT 0,
        created_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_queue_to ON queue(to_fpr, id);
      CREATE INDEX IF NOT EXISTS idx_queue_exp ON queue(expires_at);
      CREATE UNIQUE INDEX IF NOT EXISTS idx_queue_dedup ON queue(to_fpr, from_fpr, msg_id);
    `);
    sql.exec("INSERT INTO _sql_schema_migrations (id, applied_at) VALUES (4, ?)", Date.now());
  } else {
    if (currentVersion < 2) {
      sql.exec("ALTER TABLE members ADD COLUMN gen INTEGER NOT NULL DEFAULT 1");
      sql.exec("CREATE UNIQUE INDEX IF NOT EXISTS idx_queue_dedup ON queue(to_fpr, from_fpr, msg_id)");
      sql.exec("INSERT INTO _sql_schema_migrations (id, applied_at) VALUES (2, ?)", Date.now());
    }
    if (currentVersion < 3) {
      sql.exec("ALTER TABLE queue ADD COLUMN byte_size INTEGER NOT NULL DEFAULT 0");
      sql.exec("UPDATE queue SET byte_size = LENGTH(CAST(blocks AS BLOB)) WHERE byte_size = 0");
      sql.exec("INSERT INTO _sql_schema_migrations (id, applied_at) VALUES (3, ?)", Date.now());
    }
    if (currentVersion < 4) {
      // 仅执行结构化 DDL 迁移；群主角色交由 RoomEngine 在有效策略（ADMIN_FPRS / 创始成员）下原子协调
      sql.exec("ALTER TABLE members ADD COLUMN role TEXT NOT NULL DEFAULT 'member'");
      sql.exec(`
        CREATE TABLE IF NOT EXISTS pending_joins (
          fingerprint TEXT PRIMARY KEY,
          public_key TEXT NOT NULL,
          bundle TEXT,
          display_name TEXT NOT NULL DEFAULT '',
          note TEXT NOT NULL DEFAULT '',
          requested_at INTEGER NOT NULL,
          expires_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS pending_decisions (
          fingerprint TEXT PRIMARY KEY,
          status TEXT NOT NULL,
          reason TEXT NOT NULL DEFAULT '',
          decided_at INTEGER NOT NULL,
          expires_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS pending_sessions (
          token_hash TEXT PRIMARY KEY,
          fingerprint TEXT NOT NULL,
          expires_at INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_pending_sessions_fpr ON pending_sessions(fingerprint);
      `);
      sql.exec("INSERT INTO _sql_schema_migrations (id, applied_at) VALUES (4, ?)", Date.now());
    }
  }
}

function normalizeRole(raw: string | null | undefined): MemberRole {
  return raw === "owner" || raw === "admin" ? raw : "member";
}

function effectiveRoleForPolicy(member: StoredMember, policy: ModerationPolicy): MemberRole {
  if (policy.mode !== "group") return "member";
  if (policy.fixedOwners !== null && policy.fixedOwners.length > 0) {
    if (policy.fixedOwners.includes(member.fingerprint)) return "owner";
    return member.role === "admin" ? "admin" : "member";
  }
  return member.role;
}

function isActorAllowed(actorFpr: string, policy: ModerationPolicy): boolean {
  if (!policy.allowedFprs) return true;
  return policy.allowedFprs.includes(actorFpr);
}

function pickSuccessor(members: StoredMember[]): StoredMember | null {
  if (members.length === 0 || members.some((m) => m.role === "owner")) return null;
  return members.find((m) => m.role === "admin") ?? members[0];
}

export class DurableObjectSqliteStore implements RoomStore {
  constructor(
    private readonly sql: SqlStorageLike,
    private readonly transactionSyncFn?: <T>(fn: () => T) => T,
  ) {}

  private runTransactionSync<T>(fn: () => T): T {
    return this.transactionSyncFn ? this.transactionSyncFn(fn) : fn();
  }

  private memberGetSync(fpr: string): StoredMember | null {
    const rows = this.sql
      .exec<{
        fingerprint: string;
        public_key: string;
        bundle: string | null;
        joined_at: number;
        updated_at: number;
        gen: number;
        role: string;
      }>("SELECT fingerprint, public_key, bundle, joined_at, updated_at, gen, role FROM members WHERE fingerprint = ?", fpr)
      .toArray();
    if (rows.length === 0) return null;
    const r = rows[0];
    return {
      fingerprint: r.fingerprint,
      publicKey: r.public_key,
      bundle: r.bundle ?? null,
      joinedAt: Number(r.joined_at),
      updatedAt: Number(r.updated_at),
      gen: Number(r.gen ?? 1),
      role: normalizeRole(r.role),
    };
  }

  private memberListSync(): StoredMember[] {
    const rows = this.sql
      .exec<{
        fingerprint: string;
        public_key: string;
        bundle: string | null;
        joined_at: number;
        updated_at: number;
        gen: number;
        role: string;
      }>("SELECT fingerprint, public_key, bundle, joined_at, updated_at, gen, role FROM members ORDER BY joined_at ASC, fingerprint ASC")
      .toArray();
    return rows.map((r) => ({
      fingerprint: r.fingerprint,
      publicKey: r.public_key,
      bundle: r.bundle ?? null,
      joinedAt: Number(r.joined_at),
      updatedAt: Number(r.updated_at),
      gen: Number(r.gen ?? 1),
      role: normalizeRole(r.role),
    }));
  }

  private purgePendingExpiredSync(now: number): void {
    this.sql.exec("DELETE FROM pending_joins WHERE expires_at < ?", now);
    this.sql.exec("DELETE FROM pending_decisions WHERE expires_at < ?", now);
    this.sql.exec("DELETE FROM pending_sessions WHERE expires_at < ?", now);
  }

  private clearPendingForFprSync(fpr: string): void {
    this.sql.exec("DELETE FROM pending_joins WHERE fingerprint = ?", fpr);
    this.sql.exec("DELETE FROM pending_decisions WHERE fingerprint = ?", fpr);
    this.sql.exec("DELETE FROM pending_sessions WHERE fingerprint = ?", fpr);
  }

  async noncePut(nonce: string, expiresAt: number): Promise<void> {
    this.sql.exec("INSERT OR REPLACE INTO nonces (nonce, expires_at) VALUES (?, ?)", nonce, expiresAt);
  }

  async nonceConsume(nonce: string, now: number): Promise<boolean> {
    const rows = this.sql
      .exec<{ expires_at: number }>("SELECT expires_at FROM nonces WHERE nonce = ?", nonce)
      .toArray();
    if (rows.length === 0) return false;
    this.sql.exec("DELETE FROM nonces WHERE nonce = ?", nonce);
    return Number(rows[0].expires_at) >= now;
  }

  async memberGet(fpr: string): Promise<StoredMember | null> {
    return this.memberGetSync(fpr);
  }

  async memberList(): Promise<StoredMember[]> {
    return this.memberListSync();
  }

  async memberJoinAtomic(
    member: Omit<StoredMember, "gen" | "role"> & { role?: MemberRole },
    maxMembers: number,
  ): Promise<MemberJoinResult> {
    const existing = this.memberGetSync(member.fingerprint);
    if (existing) {
      const nextGen = existing.gen + 1;
      const nextBundle = member.bundle ?? existing.bundle;
      const nextRole: MemberRole = member.role === "owner" ? "owner" : existing.role;
      this.sql.exec(
        "UPDATE members SET public_key = ?, bundle = ?, updated_at = ?, gen = ?, role = ? WHERE fingerprint = ?",
        member.publicKey,
        nextBundle,
        member.updatedAt,
        nextGen,
        nextRole,
        member.fingerprint,
      );
      this.clearPendingForFprSync(member.fingerprint);
      return {
        status: "updated",
        member: {
          ...existing,
          publicKey: member.publicKey,
          bundle: nextBundle,
          updatedAt: member.updatedAt,
          gen: nextGen,
          role: nextRole,
        },
      };
    }
    const countRow = this.sql.exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM members").one();
    if (Number(countRow?.cnt ?? 0) >= maxMembers) {
      return { status: "room_full" };
    }
    const role: MemberRole = member.role ?? "member";
    this.sql.exec(
      "INSERT INTO members (fingerprint, public_key, bundle, joined_at, updated_at, gen, role) VALUES (?, ?, ?, ?, ?, 1, ?)",
      member.fingerprint,
      member.publicKey,
      member.bundle,
      member.joinedAt,
      member.updatedAt,
      role,
    );
    this.clearPendingForFprSync(member.fingerprint);
    return { status: "inserted", member: { ...member, gen: 1, role } };
  }

  async memberJoinOrPendingAtomic(params: MemberJoinOrPendingParams): Promise<MemberJoinOrPendingResult> {
    const {
      member,
      mode,
      maxMembers,
      joinApproval,
      isEnvOwner,
      hasEnvAdmins,
      pendingMeta,
      maxPending,
      pendingTokenHash,
      now,
    } = params;
    // 单次同步帧执行：清理过期 -> 既有成员刷新 -> 容量校验 -> 首个群主/白名单直接准入或入队待审批
    this.purgePendingExpiredSync(now);

    const existing = this.memberGetSync(member.fingerprint);
    if (existing) {
      const nextGen = existing.gen + 1;
      const nextBundle = member.bundle ?? existing.bundle;
      const nextRole: MemberRole = isEnvOwner ? "owner" : existing.role;
      this.sql.exec(
        "UPDATE members SET public_key = ?, bundle = ?, updated_at = ?, gen = ?, role = ? WHERE fingerprint = ?",
        member.publicKey,
        nextBundle,
        member.updatedAt,
        nextGen,
        nextRole,
        member.fingerprint,
      );
      this.clearPendingForFprSync(member.fingerprint);
      return {
        status: "updated",
        member: {
          ...existing,
          publicKey: member.publicKey,
          bundle: nextBundle,
          updatedAt: member.updatedAt,
          gen: nextGen,
          role: nextRole,
        },
      };
    }

    const memberCount = Number(this.sql.exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM members").one()?.cnt ?? 0);
    if (memberCount >= maxMembers) {
      return { status: "room_full" };
    }

    const isFoundingOwner = mode === "group" && !hasEnvAdmins && memberCount === 0;
    const directAdmit = !joinApproval || isEnvOwner || isFoundingOwner;
    if (directAdmit) {
      const role: MemberRole = mode === "group" && (isEnvOwner || isFoundingOwner) ? "owner" : "member";
      this.sql.exec(
        "INSERT INTO members (fingerprint, public_key, bundle, joined_at, updated_at, gen, role) VALUES (?, ?, ?, ?, ?, 1, ?)",
        member.fingerprint,
        member.publicKey,
        member.bundle,
        member.joinedAt,
        member.updatedAt,
        role,
      );
      this.clearPendingForFprSync(member.fingerprint);
      return { status: "inserted", member: { ...member, gen: 1, role } };
    }

    const existingPending = this.sql
      .exec<{ fingerprint: string; requested_at: number }>(
        "SELECT fingerprint, requested_at FROM pending_joins WHERE fingerprint = ?",
        member.fingerprint,
      )
      .toArray();
    if (existingPending.length === 0) {
      const pendingCnt = Number(
        this.sql.exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM pending_joins WHERE expires_at >= ?", now).one()?.cnt ?? 0,
      );
      if (pendingCnt >= maxPending) {
        return { status: "pending_full" };
      }
    }
    const effectiveRequestedAt =
      existingPending.length > 0
        ? Math.max(pendingMeta.requestedAt, Number(existingPending[0].requested_at ?? 0) + 1)
        : pendingMeta.requestedAt;

    this.sql.exec(
      "INSERT OR REPLACE INTO pending_joins (fingerprint, public_key, bundle, display_name, note, requested_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
      member.fingerprint,
      member.publicKey,
      member.bundle,
      pendingMeta.displayName,
      pendingMeta.note,
      effectiveRequestedAt,
      pendingMeta.expiresAt,
    );
    this.sql.exec("DELETE FROM pending_decisions WHERE fingerprint = ?", member.fingerprint);
    this.sql.exec("DELETE FROM pending_sessions WHERE fingerprint = ?", member.fingerprint);
    this.sql.exec(
      "INSERT OR REPLACE INTO pending_sessions (token_hash, fingerprint, expires_at) VALUES (?, ?, ?)",
      pendingTokenHash,
      member.fingerprint,
      pendingMeta.expiresAt,
    );
    return {
      status: "pending",
      pending: {
        fingerprint: member.fingerprint,
        publicKey: member.publicKey,
        bundle: member.bundle,
        displayName: pendingMeta.displayName,
        note: pendingMeta.note,
        requestedAt: effectiveRequestedAt,
        expiresAt: pendingMeta.expiresAt,
      },
    };
  }

  async memberUpdateIfExists(
    fpr: string,
    patch: { publicKey?: string; bundle?: string | null; updatedAt: number },
    expectedGen?: number,
  ): Promise<MemberUpdateResult> {
    const existing = this.memberGetSync(fpr);
    if (!existing) return { status: "not_found" };
    if (expectedGen !== undefined && existing.gen !== expectedGen) {
      return { status: "conflict", member: existing };
    }
    const nextGen = existing.gen + 1;
    const nextPub = patch.publicKey ?? existing.publicKey;
    const nextBundle = patch.bundle !== undefined ? patch.bundle : existing.bundle;
    this.sql.exec(
      "UPDATE members SET public_key = ?, bundle = ?, updated_at = ?, gen = ? WHERE fingerprint = ?",
      nextPub,
      nextBundle,
      patch.updatedAt,
      nextGen,
      fpr,
    );
    return {
      status: "updated",
      member: {
        ...existing,
        publicKey: nextPub,
        bundle: nextBundle,
        updatedAt: patch.updatedAt,
        gen: nextGen,
      },
    };
  }

  async memberSetRole(fpr: string, role: MemberRole): Promise<MemberUpdateResult> {
    const existing = this.memberGetSync(fpr);
    if (!existing) return { status: "not_found" };
    this.sql.exec("UPDATE members SET role = ? WHERE fingerprint = ?", role, fpr);
    return { status: "updated", member: { ...existing, role } };
  }

  async memberSetRoleAtomic(params: {
    actorFpr: string;
    policy: ModerationPolicy;
    targetFpr: string;
    nextRole: "admin" | "member";
  }): Promise<MemberRoleUpdateResult> {
    return this.runTransactionSync(() => {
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
      const actor = this.memberGetSync(actorFpr);
      if (!actor) return { status: "not_member" };
      if (effectiveRoleForPolicy(actor, policy) !== "owner") {
        return { status: "forbidden" };
      }
      const target = this.memberGetSync(targetFpr);
      if (!target) return { status: "unknown_member" };
      if (policy.fixedOwners !== null && policy.fixedOwners.includes(targetFpr)) {
        return { status: "cannot_demote_env_owner" };
      }
      if (effectiveRoleForPolicy(target, policy) === "owner") {
        return { status: "forbidden" };
      }
      this.sql.exec("UPDATE members SET role = ? WHERE fingerprint = ?", nextRole, targetFpr);
      return { status: "updated", member: { ...target, role: nextRole } };
    });
  }

  private memberDeleteSync(fpr: string, opts?: { promoteSuccessor?: boolean; fixedOwners?: string[] | null }): void {
    this.sql.exec("DELETE FROM members WHERE fingerprint = ?", fpr);
    this.sql.exec("DELETE FROM sessions WHERE fingerprint = ?", fpr);
    this.sql.exec("DELETE FROM presence WHERE fingerprint = ?", fpr);
    this.sql.exec("DELETE FROM queue WHERE to_fpr = ?", fpr);
    this.clearPendingForFprSync(fpr);
    if (opts?.promoteSuccessor && !opts.fixedOwners) {
      const successor = pickSuccessor(this.memberListSync());
      if (successor) {
        this.sql.exec("UPDATE members SET role = 'owner' WHERE fingerprint = ?", successor.fingerprint);
      }
    }
  }

  async memberKickAtomic(params: {
    actorFpr: string;
    policy: ModerationPolicy;
    targetFpr: string;
  }): Promise<MemberKickResult> {
    return this.runTransactionSync(() => {
      const { actorFpr, policy, targetFpr } = params;
      if (policy.mode !== "group" || !isActorAllowed(actorFpr, policy)) {
        return { status: "forbidden" };
      }
      if (actorFpr === targetFpr) {
        return { status: "cannot_kick_self" };
      }
      const actor = this.memberGetSync(actorFpr);
      if (!actor) return { status: "not_member" };
      const actorRole = effectiveRoleForPolicy(actor, policy);
      if (actorRole !== "owner" && actorRole !== "admin") {
        return { status: "forbidden" };
      }
      const target = this.memberGetSync(targetFpr);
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
      this.memberDeleteSync(targetFpr, {
        promoteSuccessor: policy.mode === "group" && policy.fixedOwners === null,
        fixedOwners: policy.fixedOwners,
      });
      return { status: "kicked" };
    });
  }

  async reconcileOwners(policy: ModerationPolicy): Promise<StoredMember[]> {
    return this.runTransactionSync(() => {
      const members = this.memberListSync();
      if (policy.mode !== "group") {
        for (const m of members) {
          if (m.role !== "member") {
            this.sql.exec("UPDATE members SET role = 'member' WHERE fingerprint = ?", m.fingerprint);
          }
        }
        return this.memberListSync();
      }
      if (policy.fixedOwners !== null && policy.fixedOwners.length > 0) {
        const fixedSet = new Set(policy.fixedOwners);
        for (const m of members) {
          if (fixedSet.has(m.fingerprint)) {
            if (m.role !== "owner") {
              this.sql.exec("UPDATE members SET role = 'owner' WHERE fingerprint = ?", m.fingerprint);
            }
          } else if (m.role === "owner") {
            this.sql.exec("UPDATE members SET role = 'member' WHERE fingerprint = ?", m.fingerprint);
          }
        }
        return this.memberListSync();
      }
      const existingOwners = members.filter((m) => m.role === "owner");
      if (existingOwners.length > 1) {
        // 无固定群主列表时仅保留唯一最早群主（同时间戳按指纹字典序），其余重复 owner 降为 admin
        for (const extra of existingOwners.slice(1)) {
          this.sql.exec("UPDATE members SET role = 'admin' WHERE fingerprint = ?", extra.fingerprint);
        }
        return this.memberListSync();
      }
      if (existingOwners.length === 0) {
        const successor = pickSuccessor(members);
        if (successor) {
          this.sql.exec("UPDATE members SET role = 'owner' WHERE fingerprint = ?", successor.fingerprint);
        }
      }
      return this.memberListSync();
    });
  }

  async memberDelete(fpr: string, opts?: { promoteSuccessor?: boolean; fixedOwners?: string[] | null }): Promise<void> {
    this.runTransactionSync(() => {
      this.memberDeleteSync(fpr, opts);
    });
  }

  async sessionPutIfMember(tokenHash: string, fpr: string, expectedGen: number, now: number): Promise<boolean> {
    const existing = this.memberGetSync(fpr);
    if (!existing || existing.gen !== expectedGen) return false;
    this.sql.exec(
      "INSERT OR REPLACE INTO sessions (token_hash, fingerprint, created_at) VALUES (?, ?, ?)",
      tokenHash,
      fpr,
      now,
    );
    return true;
  }

  async sessionGetFpr(tokenHash: string): Promise<string | null> {
    const rows = this.sql
      .exec<{ fingerprint: string }>("SELECT fingerprint FROM sessions WHERE token_hash = ?", tokenHash)
      .toArray();
    return rows.length > 0 ? rows[0].fingerprint : null;
  }

  async pendingCount(now: number): Promise<number> {
    this.purgePendingExpiredSync(now);
    const row = this.sql
      .exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM pending_joins WHERE expires_at >= ?", now)
      .one();
    return Number(row?.cnt ?? 0);
  }

  async pendingList(now: number): Promise<PendingJoinRecord[]> {
    this.purgePendingExpiredSync(now);
    const rows = this.sql
      .exec<{
        fingerprint: string;
        public_key: string;
        bundle: string | null;
        display_name: string;
        note: string;
        requested_at: number;
        expires_at: number;
      }>(
        "SELECT fingerprint, public_key, bundle, display_name, note, requested_at, expires_at FROM pending_joins WHERE expires_at >= ? ORDER BY requested_at ASC",
        now,
      )
      .toArray();
    return rows.map((r) => ({
      fingerprint: r.fingerprint,
      publicKey: r.public_key,
      bundle: r.bundle ?? null,
      displayName: r.display_name ?? "",
      note: r.note ?? "",
      requestedAt: Number(r.requested_at),
      expiresAt: Number(r.expires_at),
    }));
  }

  async pendingGet(fpr: string, now: number): Promise<PendingJoinRecord | null> {
    this.purgePendingExpiredSync(now);
    const rows = this.sql
      .exec<{
        fingerprint: string;
        public_key: string;
        bundle: string | null;
        display_name: string;
        note: string;
        requested_at: number;
        expires_at: number;
      }>(
        "SELECT fingerprint, public_key, bundle, display_name, note, requested_at, expires_at FROM pending_joins WHERE fingerprint = ? AND expires_at >= ?",
        fpr,
        now,
      )
      .toArray();
    if (rows.length === 0) return null;
    const r = rows[0];
    return {
      fingerprint: r.fingerprint,
      publicKey: r.public_key,
      bundle: r.bundle ?? null,
      displayName: r.display_name ?? "",
      note: r.note ?? "",
      requestedAt: Number(r.requested_at),
      expiresAt: Number(r.expires_at),
    };
  }

  async pendingTokenGetFpr(tokenHash: string, now: number): Promise<string | null> {
    this.purgePendingExpiredSync(now);
    const rows = this.sql
      .exec<{ fingerprint: string }>(
        "SELECT fingerprint FROM pending_sessions WHERE token_hash = ? AND expires_at >= ?",
        tokenHash,
        now,
      )
      .toArray();
    return rows.length > 0 ? rows[0].fingerprint : null;
  }

  async pendingDecisionGet(fpr: string, now: number): Promise<PendingDecisionRecord | null> {
    this.purgePendingExpiredSync(now);
    const rows = this.sql
      .exec<{
        fingerprint: string;
        status: string;
        reason: string;
        decided_at: number;
        expires_at: number;
      }>(
        "SELECT fingerprint, status, reason, decided_at, expires_at FROM pending_decisions WHERE fingerprint = ? AND expires_at >= ?",
        fpr,
        now,
      )
      .toArray();
    if (rows.length === 0) return null;
    const r = rows[0];
    return {
      fingerprint: r.fingerprint,
      status: r.status === "approved" ? "approved" : "rejected",
      reason: r.reason ?? "",
      decidedAt: Number(r.decided_at),
      expiresAt: Number(r.expires_at),
    };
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
    return this.runTransactionSync(() => {
      this.purgePendingExpiredSync(params.now);
      if (params.policy.mode !== "group" || !isActorAllowed(params.actorFpr, params.policy)) {
        return { status: "forbidden" };
      }
      const actor = this.memberGetSync(params.actorFpr);
      if (!actor) return { status: "not_member" };
      const actorRole = effectiveRoleForPolicy(actor, params.policy);
      if (actorRole !== "owner" && actorRole !== "admin") {
        return { status: "forbidden" };
      }
      const rows = this.sql
        .exec<{
          fingerprint: string;
          public_key: string;
          bundle: string | null;
          requested_at: number;
        }>(
          "SELECT fingerprint, public_key, bundle, requested_at FROM pending_joins WHERE fingerprint = ? AND expires_at >= ?",
          params.targetFpr,
          params.now,
        )
        .toArray();
      if (rows.length === 0) return { status: "not_found" };
      const p = rows[0];
      if (
        params.expectedRequestedAt !== undefined &&
        Number(p.requested_at) !== params.expectedRequestedAt
      ) {
        return { status: "conflict" };
      }
      const existing = this.memberGetSync(params.targetFpr);
      if (!existing) {
        const cnt = Number(this.sql.exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM members").one()?.cnt ?? 0);
        if (cnt >= params.maxMembers) return { status: "room_full" };
        this.sql.exec(
          "INSERT INTO members (fingerprint, public_key, bundle, joined_at, updated_at, gen, role) VALUES (?, ?, ?, ?, ?, 1, 'member')",
          p.fingerprint,
          p.public_key,
          p.bundle,
          params.now,
          params.now,
        );
      } else {
        const nextGen = existing.gen + 1;
        const nextBundle = p.bundle ?? existing.bundle;
        this.sql.exec(
          "UPDATE members SET public_key = ?, bundle = ?, updated_at = ?, gen = ? WHERE fingerprint = ?",
          p.public_key,
          nextBundle,
          params.now,
          nextGen,
          params.targetFpr,
        );
      }
      this.sql.exec("DELETE FROM pending_joins WHERE fingerprint = ?", params.targetFpr);
      this.sql.exec(
        "INSERT OR REPLACE INTO pending_decisions (fingerprint, status, reason, decided_at, expires_at) VALUES (?, 'approved', '', ?, ?)",
        params.targetFpr,
        params.now,
        params.decisionExpiresAt,
      );
      this.sql.exec(
        "UPDATE pending_sessions SET expires_at = ? WHERE fingerprint = ?",
        params.decisionExpiresAt,
        params.targetFpr,
      );
      const member = this.memberGetSync(params.targetFpr)!;
      return { status: "approved", member };
    });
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
    return this.runTransactionSync(() => {
      this.purgePendingExpiredSync(params.now);
      if (params.policy.mode !== "group" || !isActorAllowed(params.actorFpr, params.policy)) {
        return { status: "forbidden" };
      }
      const actor = this.memberGetSync(params.actorFpr);
      if (!actor) return { status: "not_member" };
      const actorRole = effectiveRoleForPolicy(actor, params.policy);
      if (actorRole !== "owner" && actorRole !== "admin") {
        return { status: "forbidden" };
      }
      const rows = this.sql
        .exec<{ fingerprint: string; requested_at: number }>(
          "SELECT fingerprint, requested_at FROM pending_joins WHERE fingerprint = ? AND expires_at >= ?",
          params.targetFpr,
          params.now,
        )
        .toArray();
      if (rows.length === 0) return { status: "not_found" };
      if (
        params.expectedRequestedAt !== undefined &&
        Number(rows[0].requested_at) !== params.expectedRequestedAt
      ) {
        return { status: "conflict" };
      }
      this.sql.exec("DELETE FROM pending_joins WHERE fingerprint = ?", params.targetFpr);
      this.sql.exec(
        "INSERT OR REPLACE INTO pending_decisions (fingerprint, status, reason, decided_at, expires_at) VALUES (?, 'rejected', ?, ?, ?)",
        params.targetFpr,
        params.reason,
        params.now,
        params.decisionExpiresAt,
      );
      this.sql.exec(
        "UPDATE pending_sessions SET expires_at = ? WHERE fingerprint = ?",
        params.decisionExpiresAt,
        params.targetFpr,
      );
      return { status: "rejected" };
    });
  }

  async pendingCancelAtomic(params: { tokenHash: string; now: number }): Promise<PendingCancelAtomicResult> {
    return this.runTransactionSync(() => {
      this.purgePendingExpiredSync(params.now);
      const tokenRows = this.sql
        .exec<{ fingerprint: string }>(
          "SELECT fingerprint FROM pending_sessions WHERE token_hash = ? AND expires_at >= ?",
          params.tokenHash,
          params.now,
        )
        .toArray();
      if (tokenRows.length === 0) return { status: "bad_token" };
      const targetFpr = tokenRows[0].fingerprint;

      const pendingRows = this.sql
        .exec<{ fingerprint: string }>(
          "SELECT fingerprint FROM pending_joins WHERE fingerprint = ? AND expires_at >= ?",
          targetFpr,
          params.now,
        )
        .toArray();
      if (pendingRows.length > 0) {
        this.clearPendingForFprSync(targetFpr);
        return { status: "cancelled", fingerprint: targetFpr };
      }

      const decRows = this.sql
        .exec<{ status: string; reason: string }>(
          "SELECT status, reason FROM pending_decisions WHERE fingerprint = ? AND expires_at >= ?",
          targetFpr,
          params.now,
        )
        .toArray();
      if (decRows.length > 0) {
        if (decRows[0].status === "approved") {
          return { status: "already_approved", fingerprint: targetFpr };
        }
        return {
          status: "already_rejected",
          fingerprint: targetFpr,
          reason: decRows[0].reason || undefined,
        };
      }

      if (this.memberGetSync(targetFpr)) {
        return { status: "already_approved", fingerprint: targetFpr };
      }
      return { status: "not_found" };
    });
  }

  async presenceTouch(fpr: string, expiresAt: number): Promise<void> {
    this.sql.exec("INSERT OR REPLACE INTO presence (fingerprint, expires_at) VALUES (?, ?)", fpr, expiresAt);
  }

  async presenceList(now: number): Promise<string[]> {
    this.sql.exec("DELETE FROM presence WHERE expires_at < ?", now);
    const rows = this.sql
      .exec<{ fingerprint: string }>("SELECT fingerprint FROM presence WHERE expires_at >= ?", now)
      .toArray();
    return rows.map((r) => r.fingerprint);
  }

  async queueCount(toFpr: string, now: number): Promise<number> {
    const row = this.sql
      .exec<{ cnt: number }>(
        "SELECT COUNT(*) AS cnt FROM queue WHERE to_fpr = ? AND expires_at >= ?",
        toFpr,
        now,
      )
      .one();
    return Number(row?.cnt ?? 0);
  }

  async queuePush(
    msg: Omit<QueuedMessage, "id">,
    maxQueue: number,
    now: number,
    maxQueueBytes = 16 * 1024 * 1024,
  ): Promise<QueuePushResult> {
    // 单次同步帧完成：清理过期 → 幂等去重 → 条数与总字节上限检查（P0-12） → 插入，中间无 await
    this.sql.exec("DELETE FROM queue WHERE expires_at < ?", now);
    const dupRows = this.sql
      .exec<{ id: number }>(
        "SELECT id FROM queue WHERE to_fpr = ? AND from_fpr = ? AND msg_id = ?",
        msg.toFpr,
        msg.fromFpr,
        msg.msgId,
      )
      .toArray();
    if (dupRows.length > 0) {
      return { ok: true, id: String(dupRows[0].id), duplicate: true };
    }
    const blocksJson = JSON.stringify(msg.blocks);
    const byteSize = encoder.encode(blocksJson).byteLength;
    const statsRow = this.sql
      .exec<{ cnt: number; total_bytes: number }>(
        "SELECT COUNT(*) AS cnt, COALESCE(SUM(byte_size), 0) AS total_bytes FROM queue WHERE to_fpr = ? AND expires_at >= ?",
        msg.toFpr,
        now,
      )
      .one();
    if (Number(statsRow?.cnt ?? 0) >= maxQueue) return { ok: false };
    if (Number(statsRow?.total_bytes ?? 0) + byteSize > maxQueueBytes) return { ok: false };

    this.sql.exec(
      "INSERT INTO queue (to_fpr, from_fpr, msg_id, blocks, byte_size, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
      msg.toFpr,
      msg.fromFpr,
      msg.msgId,
      blocksJson,
      byteSize,
      msg.createdAt,
      msg.expiresAt,
    );
    const inserted = this.sql
      .exec<{ id: number }>(
        "SELECT id FROM queue WHERE to_fpr = ? AND from_fpr = ? AND msg_id = ?",
        msg.toFpr,
        msg.fromFpr,
        msg.msgId,
      )
      .one();
    return { ok: true, id: String(inserted.id) };
  }

  async queuePeek(
    toFpr: string,
    maxBytes: number,
    now: number,
    opts?: { tombstoneOversized?: boolean },
  ): Promise<QueuePeekResult> {
    this.sql.exec("DELETE FROM queue WHERE expires_at < ?", now);
    if (maxBytes <= 0) {
      return { messages: [], hasMore: (await this.queueCount(toFpr, now)) > 0 };
    }
    const tombstoneOversized = opts?.tombstoneOversized === true;
    const messages: WireMessage[] = [];
    let usedBytes = 0;
    let hasMore = false;
    let lastId = 0;
    const BATCH_LIMIT = 32;

    const hasRowsAfter = (afterId: number): boolean => {
      const nextRows = this.sql
        .exec<{ id: number }>(
          "SELECT id FROM queue WHERE to_fpr = ? AND expires_at >= ? AND id > ? ORDER BY id ASC LIMIT 1",
          toFpr,
          now,
          afterId,
        )
        .toArray();
      return nextRows.length > 0;
    };

    // P0-12, P1-20 & NEW6-P1-01:
    // 严格先读轻量元数据（id, from_fpr, msg_id, byte_size, created_at），绝不在过滤预算前投影或解析大体积 blocks 正文！
    // - 远超限行（含 1,536,000 B 遗留行）：在元数据阶段即可精确判定跳过或直接拼出紧凑墓碑，0 次 blocks 列读取、0 次 JSON.parse；
    // - 可装入预算的行：仅按主键单行读取 blocks 并解析；
    // - 优先使用 keyset 流式游标（0 次 toArray），缺失 Symbol.iterator 时退化为轻量元数据分页 + 按主键单行取体。
    type QueueMetaRow = {
      id: number;
      from_fpr: string;
      msg_id: string;
      byte_size: number;
      created_at: number;
    };

    const exactWireBytesFromMeta = (r: QueueMetaRow): number | null => {
      const bSz = Number(r.byte_size ?? 0);
      if (!Number.isFinite(bSz) || bSz <= 0) return null;
      const idLen = String(Number(r.id)).length;
      const fromJsonLen = encoder.encode(JSON.stringify(r.from_fpr)).byteLength;
      const msgIdJsonLen = encoder.encode(JSON.stringify(r.msg_id)).byteLength;
      const createdLen = String(Number(r.created_at)).length;
      // {"queue_id":"<id>","from":<fromJson>,"msg_id":<msgIdJson>,"blocks":<blocks>,"created_at":<created>}
      // 固定键名与标点 = 57 bytes
      return bSz + 57 + idLen + fromJsonLen + msgIdJsonLen + createdLen;
    };

    const firstMetaCursor = this.sql.exec<QueueMetaRow>(
      "SELECT id, from_fpr, msg_id, byte_size, created_at FROM queue WHERE to_fpr = ? AND expires_at >= ? AND id > ? ORDER BY id ASC LIMIT ?",
      toFpr,
      now,
      lastId,
      BATCH_LIMIT,
    );

    const useIterable = typeof firstMetaCursor[Symbol.iterator] === "function";
    const fetchBlocksById = (rowId: number): string | null => {
      if (useIterable) {
        try {
          const row = this.sql
            .exec<{ blocks: string }>("SELECT blocks FROM queue WHERE id = ? AND to_fpr = ?", rowId, toFpr)
            .one();
          return typeof row?.blocks === "string" ? row.blocks : null;
        } catch (err) {
          // NEW7-P2-02: 严禁将 SQLite 瞬时存储异常当作“行不存在”静默跳过导致漏页或乱序！
          // 仅当异常明确表示空结果且复核确认该主键已不存在时才返回 null，其余存储异常原样向上抛出。
          const msg = err instanceof Error ? err.message : String(err);
          if (/expected\s+(?:exactly\s+)?one\s+row|no\s+rows|zero\s+rows|0\s+rows|did\s+not\s+return\s+any\s+rows/i.test(msg)) {
            const existsRow = this.sql
              .exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM queue WHERE id = ? AND to_fpr = ?", rowId, toFpr)
              .one();
            if (Number(existsRow?.cnt ?? 0) === 0) {
              return null;
            }
          }
          throw err;
        }
      }
      const rows = this.sql
        .exec<{ blocks: string }>("SELECT blocks FROM queue WHERE id = ? AND to_fpr = ?", rowId, toFpr)
        .toArray();
      return rows.length > 0 && typeof rows[0].blocks === "string" ? rows[0].blocks : null;
    };

    const processMetaRow = (r: QueueMetaRow): "continue" | "stop" => {
      const rowId = Number(r.id);
      const metaSz = exactWireBytesFromMeta(r);
      if (metaSz !== null && usedBytes + metaSz > maxBytes) {
        if (messages.length === 0 && tombstoneOversized) {
          messages.push({
            queue_id: String(rowId),
            from: r.from_fpr,
            msg_id: r.msg_id,
            blocks: [],
            created_at: Number(r.created_at),
            oversized: true,
            byte_size: metaSz,
          });
          hasMore = hasRowsAfter(rowId);
        } else {
          hasMore = true;
        }
        return "stop";
      }

      const rawBlocks = fetchBlocksById(rowId);
      if (rawBlocks === null) {
        lastId = rowId;
        return "continue";
      }
      const wire: WireMessage = {
        queue_id: String(rowId),
        from: r.from_fpr,
        msg_id: r.msg_id,
        blocks: safeParseBlocks(rawBlocks),
        created_at: Number(r.created_at),
      };
      const sz = encoder.encode(JSON.stringify(wire)).byteLength;
      if (usedBytes + sz > maxBytes) {
        if (messages.length === 0 && tombstoneOversized) {
          messages.push({
            queue_id: String(rowId),
            from: r.from_fpr,
            msg_id: r.msg_id,
            blocks: [],
            created_at: Number(r.created_at),
            oversized: true,
            byte_size: sz,
          });
          hasMore = hasRowsAfter(rowId);
        } else {
          hasMore = true;
        }
        return "stop";
      }
      messages.push(wire);
      usedBytes += sz;
      lastId = rowId;
      return "continue";
    };

    if (useIterable) {
      let curCursor: Iterable<QueueMetaRow> = firstMetaCursor as Iterable<QueueMetaRow>;
      while (true) {
        let fetchedInBatch = 0;
        let stoppedEarly = false;
        for (const r of curCursor) {
          fetchedInBatch += 1;
          if (processMetaRow(r) === "stop") {
            stoppedEarly = true;
            break;
          }
        }
        if (stoppedEarly || fetchedInBatch < BATCH_LIMIT) break;
        curCursor = this.sql.exec<QueueMetaRow>(
          "SELECT id, from_fpr, msg_id, byte_size, created_at FROM queue WHERE to_fpr = ? AND expires_at >= ? AND id > ? ORDER BY id ASC LIMIT ?",
          toFpr,
          now,
          lastId,
          BATCH_LIMIT,
        ) as Iterable<QueueMetaRow>;
      }
      return { messages, hasMore };
    }

    // 降级路径（无 Symbol.iterator）：复用同一轻量元数据分页 + 按主键按需取体逻辑
    let metaRows = firstMetaCursor.toArray();
    while (metaRows.length > 0) {
      let stoppedEarly = false;
      for (const r of metaRows) {
        if (processMetaRow(r) === "stop") {
          stoppedEarly = true;
          break;
        }
      }
      if (stoppedEarly || metaRows.length < BATCH_LIMIT) break;
      metaRows = this.sql
        .exec<QueueMetaRow>(
          "SELECT id, from_fpr, msg_id, byte_size, created_at FROM queue WHERE to_fpr = ? AND expires_at >= ? AND id > ? ORDER BY id ASC LIMIT ?",
          toFpr,
          now,
          lastId,
          BATCH_LIMIT,
        )
        .toArray();
    }
    return { messages, hasMore };
  }

  async queueAck(toFpr: string, queueIds: string[]): Promise<number> {
    let removed = 0;
    for (const rawId of queueIds) {
      const numId = Number.parseInt(rawId, 10);
      if (!Number.isFinite(numId) || numId <= 0) continue;
      const exists = this.sql
        .exec<{ id: number }>("SELECT id FROM queue WHERE to_fpr = ? AND id = ?", toFpr, numId)
        .toArray();
      if (exists.length > 0) {
        this.sql.exec("DELETE FROM queue WHERE to_fpr = ? AND id = ?", toFpr, numId);
        removed += 1;
      }
    }
    return removed;
  }

  async purgeExpired(now: number): Promise<void> {
    this.sql.exec("DELETE FROM nonces WHERE expires_at < ?", now);
    this.sql.exec("DELETE FROM presence WHERE expires_at < ?", now);
    this.sql.exec("DELETE FROM queue WHERE expires_at < ?", now);
    this.purgePendingExpiredSync(now);
  }

  /** 是否仍有带 TTL 的未过期记录（用于 alarm 自动续期清理） */
  hasExpiringRecords(): boolean {
    const q = this.sql.exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM queue").one();
    if (Number(q?.cnt ?? 0) > 0) return true;
    const n = this.sql.exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM nonces").one();
    if (Number(n?.cnt ?? 0) > 0) return true;
    const p = this.sql.exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM presence").one();
    if (Number(p?.cnt ?? 0) > 0) return true;
    const pj = this.sql.exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM pending_joins").one();
    if (Number(pj?.cnt ?? 0) > 0) return true;
    const pd = this.sql.exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM pending_decisions").one();
    if (Number(pd?.cnt ?? 0) > 0) return true;
    const ps = this.sql.exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM pending_sessions").one();
    return Number(ps?.cnt ?? 0) > 0;
  }
}

function safeParseBlocks(raw: string): string[] {
  try {
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed.filter((x): x is string => typeof x === "string") : [];
  } catch {
    return [];
  }
}
