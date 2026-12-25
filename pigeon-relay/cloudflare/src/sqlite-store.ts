// Cloudflare Durable Object SQLite 存储层（accounts / groups / group_members / queue / sessions / nonces）
// 所有多步操作均在单次同步 JS 执行帧内完成，避免 await 间隙引发竞态。
import { inspectStoredBundleMeta, type ValidatedBundleInfo } from "./auth.js";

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

export interface BlobMetaRow {
  blobId: string;
  uploaderFpr: string;
  size: number;
  sha256: string;
  createdAt: number;
  expiresAt: number;
}

export interface DeviceRow {
  fingerprint: string;
  deviceId: string;
  deviceName: string;
  createdAt: number;
  lastSeenAt: number;
  pushUrl?: string;
  pushKind?: string;
  lastPushAt?: number;
}

export interface QueuedRelayRow {
  id: number;
  toDeviceId: string;
  fromFpr: string;
  fromDeviceId: string;
  groupId: string | null;
  msgId: string;
  blocks: string[];
  kind: "msg" | "sync";
  createdAt: number;
}

export interface QueuePushItem {
  toFpr: string;
  toDeviceId?: string;
  fromFpr: string;
  fromDeviceId?: string;
  groupId: string | null;
  msgId: string;
  blocks: string[];
  kind?: "msg" | "sync";
  createdAt: number;
  expiresAt: number;
}

export interface DeliveredReceipt {
  fromFpr: string;
  to: string;
  msgId: string;
}

export type DeviceUpsertResult =
  | { ok: true; created: boolean; deviceCount: number }
  | { ok: false; reason: "too_many_devices" };

export type QueuePushResult =
  | { ok: true; id: number; duplicate: boolean }
  | { ok: false; reason: "queue_full" };

export type QueueBatchPushResult =
  | { ok: true; results: Array<{ toFpr: string; toDeviceId: string; id: number; duplicate: boolean; createdAt: number }> }
  | { ok: false; reason: "queue_full"; fullRecipient: string; fullDeviceId: string };

export type AuthCommitOutcome = {
  ok: true;
  discoverable: boolean;
  deviceId: string;
  deviceCount: number;
  deviceCreated: boolean;
  bundleMeta: ValidatedBundleInfo | null;
  queued: number;
};

export type AuthCommitResult =
  | AuthCommitOutcome
  | { ok: false; reason: "bad_nonce" | "too_many_devices" | "unknown_account" }
  | { ok: false; reason: "bad_bundle" | "bad_token"; message: string };

export type BundleUpdateResult =
  | { ok: true; bundleMeta: ValidatedBundleInfo }
  | { ok: false; reason: "bad_bundle" | "unknown_account"; message: string };

type MonotonicBundleDecision =
  | { kind: "keep"; meta: ValidatedBundleInfo | null }
  | { kind: "update"; raw: string; meta: ValidatedBundleInfo }
  | { kind: "reject"; message: string };

function isSubset(sub: string[], sup: string[]): boolean {
  if (sub.length > sup.length) return false;
  const set = new Set(sup);
  for (const x of sub) {
    if (!set.has(x)) return false;
  }
  return true;
}

function setsEqual(a: string[], b: string[]): boolean {
  return a.length === b.length && isSubset(a, b);
}

function evaluateMonotonicBundle(
  storedRaw: string | null,
  incoming: { raw: string; meta: ValidatedBundleInfo } | null,
  mode: "login" | "explicit_update",
): MonotonicBundleDecision {
  const storedTrimmed = storedRaw && storedRaw.trim() ? storedRaw.trim() : null;
  const storedMeta = storedTrimmed ? inspectStoredBundleMeta(storedTrimmed) : null;
  if (!incoming) {
    return { kind: "keep", meta: storedMeta };
  }
  const incTrimmed = incoming.raw.trim();
  if (!storedMeta) {
    return { kind: "update", raw: incTrimmed, meta: incoming.meta };
  }
  if (storedMeta.anchor && incoming.meta.anchor && incoming.meta.anchor !== storedMeta.anchor) {
    return { kind: "reject", message: "密钥束长期 PQ 身份锚与已发布版本不一致，已拒绝替换" };
  }
  if (incoming.meta.generation > storedMeta.generation) {
    // R3-P1-01: 密钥代次递增时同样强制保留既有已发布吊销声明，严禁借轮换清除自吊销/上级吊销
    if (!isSubset(storedMeta.revocations, incoming.meta.revocations)) {
      return { kind: "reject", message: "新代次密钥束不能丢弃已发布的吊销声明" };
    }
    return { kind: "update", raw: incTrimmed, meta: incoming.meta };
  }
  if (incoming.meta.generation === storedMeta.generation) {
    // R2-P0-01: 先核对核心密钥材料一致（排除易变签名 bytes）；核心材料不同则严格拒绝冲突
    if (incoming.meta.materialHash !== storedMeta.materialHash) {
      return { kind: "reject", message: "同代次密钥束核心材料与已发布版本冲突" };
    }
    if (incoming.meta.hash === storedMeta.hash) {
      return { kind: "keep", meta: storedMeta };
    }
    const certsSuperset = isSubset(storedMeta.certs, incoming.meta.certs);
    const revsSuperset = isSubset(storedMeta.revocations, incoming.meta.revocations);
    const certsEqual = setsEqual(storedMeta.certs, incoming.meta.certs);
    const revsEqual = setsEqual(storedMeta.revocations, incoming.meta.revocations);
    const strictlyGrew = certsSuperset && revsSuperset && (!certsEqual || !revsEqual);
    if (mode === "login") {
      if (strictlyGrew) {
        return { kind: "update", raw: incTrimmed, meta: incoming.meta };
      }
      // 同代次等价重签：保留已发布序列化与元数据，允许正常 fresh auth 登录
      return { kind: "keep", meta: storedMeta };
    }
    if (!certsSuperset || !revsSuperset) {
      return { kind: "reject", message: "同代次密钥束缺少已发布证书或吊销声明，已拒绝覆盖" };
    }
    return { kind: "update", raw: incTrimmed, meta: incoming.meta };
  }
  if (mode === "explicit_update") {
    return { kind: "reject", message: "拒绝以旧代次密钥束回滚已发布版本" };
  }
  return { kind: "keep", meta: storedMeta };
}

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

  if (currentVersion < 4) {
    sql.exec(`
      CREATE TABLE IF NOT EXISTS devices (
        fingerprint TEXT NOT NULL,
        device_id TEXT NOT NULL,
        device_name TEXT NOT NULL DEFAULT '',
        created_at INTEGER NOT NULL,
        last_seen_at INTEGER NOT NULL,
        PRIMARY KEY (fingerprint, device_id)
      );
      CREATE INDEX IF NOT EXISTS idx_devices_fpr ON devices(fingerprint);
    `);

    const sessionCols = sql.exec<{ name: string }>("PRAGMA table_info(sessions)").toArray();
    if (!sessionCols.some((c) => c.name === "device_id")) {
      sql.exec("ALTER TABLE sessions ADD COLUMN device_id TEXT NOT NULL DEFAULT ''");
    }

    const queueCols = sql.exec<{ name: string }>("PRAGMA table_info(queue)").toArray();
    if (!queueCols.some((c) => c.name === "to_device_id")) {
      sql.exec("ALTER TABLE queue ADD COLUMN to_device_id TEXT NOT NULL DEFAULT ''");
    }
    if (!queueCols.some((c) => c.name === "from_device_id")) {
      sql.exec("ALTER TABLE queue ADD COLUMN from_device_id TEXT NOT NULL DEFAULT ''");
    }
    if (!queueCols.some((c) => c.name === "kind")) {
      sql.exec("ALTER TABLE queue ADD COLUMN kind TEXT NOT NULL DEFAULT 'msg'");
    }

    sql.exec("DROP INDEX IF EXISTS idx_queue_dedup");
    sql.exec(
      "CREATE UNIQUE INDEX IF NOT EXISTS idx_queue_dedup_v4 ON queue(to_fpr, to_device_id, from_fpr, msg_id)",
    );
    sql.exec("CREATE INDEX IF NOT EXISTS idx_queue_to_dev ON queue(to_fpr, to_device_id, id)");

    sql.exec("INSERT INTO _relay_schema_migrations (id, applied_at) VALUES (4, ?)", Date.now());
  }

  if (currentVersion < 5) {
    // v5：将 kind 纳入队列去重唯一索引，避免同 msg_id 的普通 msg 与自同步 sync 帧冲突
    sql.exec("DROP INDEX IF EXISTS idx_queue_dedup");
    sql.exec("DROP INDEX IF EXISTS idx_queue_dedup_v4");
    sql.exec(
      "CREATE UNIQUE INDEX IF NOT EXISTS idx_queue_dedup_v5 ON queue(to_fpr, to_device_id, from_fpr, kind, msg_id)",
    );
    sql.exec("INSERT INTO _relay_schema_migrations (id, applied_at) VALUES (5, ?)", Date.now());
  }

  if (currentVersion < 6) {
    // v6：设备零明文离线唤醒推送配置（push_url / push_kind / last_push_at）
    const deviceCols = sql.exec<{ name: string }>("PRAGMA table_info(devices)").toArray();
    if (!deviceCols.some((c) => c.name === "push_url")) {
      sql.exec("ALTER TABLE devices ADD COLUMN push_url TEXT NOT NULL DEFAULT ''");
    }
    if (!deviceCols.some((c) => c.name === "push_kind")) {
      sql.exec("ALTER TABLE devices ADD COLUMN push_kind TEXT NOT NULL DEFAULT ''");
    }
    if (!deviceCols.some((c) => c.name === "last_push_at")) {
      sql.exec("ALTER TABLE devices ADD COLUMN last_push_at INTEGER NOT NULL DEFAULT 0");
    }
    sql.exec("INSERT INTO _relay_schema_migrations (id, applied_at) VALUES (6, ?)", Date.now());
  }

  if (currentVersion < 7) {
    // v7：可选加密大对象旁路（R2 Blob 元数据索引与 TTL 清理追踪）
    sql.exec(`
      CREATE TABLE IF NOT EXISTS blobs (
        blob_id TEXT PRIMARY KEY,
        uploader_fpr TEXT NOT NULL,
        size INTEGER NOT NULL,
        sha256 TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_blobs_expires ON blobs(expires_at);
      CREATE INDEX IF NOT EXISTS idx_blobs_uploader ON blobs(uploader_fpr);
    `);
    sql.exec("INSERT INTO _relay_schema_migrations (id, applied_at) VALUES (7, ?)", Date.now());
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

  /** 事务化单调密钥束更新（供 update_bundle 使用）：拒绝异常身份锚替换、同代次哈希冲突与低代次回滚（P1-05） */
  accountUpdateBundleMonotonic(
    fpr: string,
    incomingRaw: string,
    incomingMeta: ValidatedBundleInfo,
    now: number,
  ): BundleUpdateResult {
    return this.runTransactionSync(() => {
      const existing = this.accountGetFull(fpr);
      if (!existing) {
        return { ok: false, reason: "unknown_account", message: "账号不存在" };
      }
      const decision = evaluateMonotonicBundle(
        existing.bundle,
        { raw: incomingRaw, meta: incomingMeta },
        "explicit_update",
      );
      if (decision.kind === "reject") {
        return { ok: false, reason: "bad_bundle", message: decision.message };
      }
      if (decision.kind === "update") {
        this.sql.exec(
          "UPDATE accounts SET bundle = ?, updated_at = ? WHERE fingerprint = ?",
          decision.raw,
          now,
          fpr,
        );
        return { ok: true, bundleMeta: decision.meta };
      }
      return { ok: true, bundleMeta: decision.meta ?? incomingMeta };
    });
  }

  private deviceUpsertInTx(
    fpr: string,
    deviceId: string,
    deviceName: string,
    now: number,
    maxDevices: number,
  ): DeviceUpsertResult {
    const existing = this.deviceGet(fpr, deviceId);
    if (existing) {
      if (deviceName) {
        this.sql.exec(
          "UPDATE devices SET device_name = ?, last_seen_at = ? WHERE fingerprint = ? AND device_id = ?",
          deviceName,
          now,
          fpr,
          deviceId,
        );
      } else {
        this.sql.exec(
          "UPDATE devices SET last_seen_at = ? WHERE fingerprint = ? AND device_id = ?",
          now,
          fpr,
          deviceId,
        );
      }
      return { ok: true, created: false, deviceCount: this.deviceCount(fpr) };
    }
    const count = this.deviceCount(fpr);
    if (count >= maxDevices) {
      return { ok: false, reason: "too_many_devices" };
    }
    this.sql.exec(
      "INSERT INTO devices (fingerprint, device_id, device_name, created_at, last_seen_at) VALUES (?, ?, ?, ?, ?)",
      fpr,
      deviceId,
      deviceName,
      now,
      now,
    );
    // 升级迁移：账号首次登记设备时，将升级前遗留的 to_device_id='' 离线队列安全归并至首台设备
    if (count === 0) {
      this.sql.exec(
        "UPDATE OR IGNORE queue SET to_device_id = ? WHERE to_fpr = ? AND to_device_id = ''",
        deviceId,
        fpr,
      );
      this.sql.exec(
        `DELETE FROM queue
         WHERE to_fpr = ? AND to_device_id = ''
           AND EXISTS (
             SELECT 1 FROM queue q2
             WHERE q2.to_fpr = queue.to_fpr
               AND q2.to_device_id = ?
               AND q2.from_fpr = queue.from_fpr
               AND q2.kind = queue.kind
               AND q2.msg_id = queue.msg_id
           )`,
        fpr,
        deviceId,
      );
    }
    return { ok: true, created: true, deviceCount: count + 1 };
  }

  /** 单事务原子提交 Register：设备上限预检 + 单调密钥束校验 + 消费 nonce + 设备登记与队列归并 + 账号更新 + 会话写入（P1-05, P2-01） */
  registerCommitAtomic(params: {
    fpr: string;
    publicKey: string;
    incomingBundle: { raw: string; meta: ValidatedBundleInfo } | null;
    discoverable?: boolean;
    deviceId: string;
    deviceName: string;
    maxDevices: number;
    nonce: string;
    tokenHash: string;
    now: number;
  }): AuthCommitResult {
    return this.runTransactionSync(() => {
      const { fpr, publicKey, incomingBundle, discoverable, deviceId, deviceName, maxDevices, nonce, tokenHash, now } =
        params;
      if (deviceId && !this.deviceGet(fpr, deviceId) && this.deviceCount(fpr) >= maxDevices) {
        return { ok: false, reason: "too_many_devices" };
      }
      const existingAccount = this.accountGetFull(fpr);
      const decision = evaluateMonotonicBundle(existingAccount?.bundle ?? null, incomingBundle, "login");
      if (decision.kind === "reject") {
        return { ok: false, reason: "bad_bundle", message: decision.message };
      }
      if (!this.nonceConsume(nonce, now)) {
        return { ok: false, reason: "bad_nonce" };
      }
      let deviceCount = this.deviceCount(fpr);
      let deviceCreated = false;
      if (deviceId) {
        const up = this.deviceUpsertInTx(fpr, deviceId, deviceName, now, maxDevices);
        if (!up.ok) {
          return { ok: false, reason: "too_many_devices" };
        }
        deviceCount = up.deviceCount;
        deviceCreated = up.created;
      }
      const effectiveBundleRaw =
        decision.kind === "update" ? decision.raw : (existingAccount?.bundle ?? null);
      const effectiveDiscoverable =
        discoverable !== undefined ? discoverable : (existingAccount?.discoverable ?? true);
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
        effectiveBundleRaw,
        effectiveDiscoverable ? 1 : 0,
        now,
        now,
      );
      if (existingAccount !== null && existingAccount.publicKey !== publicKey) {
        this.sql.exec("DELETE FROM sessions WHERE fingerprint = ?", fpr);
      }
      this.sql.exec(
        "INSERT OR REPLACE INTO sessions (token_hash, fingerprint, device_id, created_at) VALUES (?, ?, ?, ?)",
        tokenHash,
        fpr,
        deviceId,
        now,
      );
      const queued = this.queueCount(fpr, now, deviceId);
      return {
        ok: true,
        discoverable: effectiveDiscoverable,
        deviceId,
        deviceCount,
        deviceCreated,
        bundleMeta: decision.meta,
        queued,
      };
    });
  }

  /** 单事务原子提交 Auth：账号存在校验 + 设备上限预检 + 单调密钥束校验 + 消费 nonce + 设备登记与队列归并 + 账号更新 + 会话写入（P1-05, P2-01） */
  authCommitAtomic(params: {
    fpr: string;
    incomingBundle: { raw: string; meta: ValidatedBundleInfo } | null;
    discoverable?: boolean;
    deviceId: string;
    deviceName: string;
    maxDevices: number;
    nonce: string;
    tokenHash: string;
    now: number;
  }): AuthCommitResult {
    return this.runTransactionSync(() => {
      const { fpr, incomingBundle, discoverable, deviceId, deviceName, maxDevices, nonce, tokenHash, now } = params;
      const existingAccount = this.accountGetFull(fpr);
      if (!existingAccount) {
        return { ok: false, reason: "unknown_account" };
      }
      if (deviceId && !this.deviceGet(fpr, deviceId) && this.deviceCount(fpr) >= maxDevices) {
        return { ok: false, reason: "too_many_devices" };
      }
      const decision = evaluateMonotonicBundle(existingAccount.bundle, incomingBundle, "login");
      if (decision.kind === "reject") {
        return { ok: false, reason: "bad_bundle", message: decision.message };
      }
      if (!this.nonceConsume(nonce, now)) {
        return { ok: false, reason: "bad_nonce" };
      }
      let deviceCount = this.deviceCount(fpr);
      let deviceCreated = false;
      if (deviceId) {
        const up = this.deviceUpsertInTx(fpr, deviceId, deviceName, now, maxDevices);
        if (!up.ok) {
          return { ok: false, reason: "too_many_devices" };
        }
        deviceCount = up.deviceCount;
        deviceCreated = up.created;
      }
      if (decision.kind === "update") {
        this.sql.exec("UPDATE accounts SET bundle = ?, updated_at = ? WHERE fingerprint = ?", decision.raw, now, fpr);
      }
      let effectiveDiscoverable = existingAccount.discoverable;
      if (discoverable !== undefined) {
        this.sql.exec(
          "UPDATE accounts SET discoverable = ?, updated_at = ? WHERE fingerprint = ?",
          discoverable ? 1 : 0,
          now,
          fpr,
        );
        effectiveDiscoverable = discoverable;
      }
      this.sql.exec(
        "INSERT OR REPLACE INTO sessions (token_hash, fingerprint, device_id, created_at) VALUES (?, ?, ?, ?)",
        tokenHash,
        fpr,
        deviceId,
        now,
      );
      const queued = this.queueCount(fpr, now, deviceId);
      return {
        ok: true,
        discoverable: effectiveDiscoverable,
        deviceId,
        deviceCount,
        deviceCreated,
        bundleMeta: decision.meta,
        queued,
      };
    });
  }

  /** 单事务原子提交 Resume：校验绑定设备 + 更新设备活跃/可见性 + 返回实际存储密钥束元数据（P1-05, P2-01） */
  resumeCommitAtomic(params: {
    tokenHash: string;
    fpr: string;
    sessionDeviceId: string;
    requestedDeviceId: string;
    deviceName: string;
    discoverable?: boolean;
    maxDevices: number;
    now: number;
  }): AuthCommitResult {
    return this.runTransactionSync(() => {
      const { tokenHash, fpr, sessionDeviceId, requestedDeviceId, deviceName, discoverable, maxDevices, now } = params;
      const existingAccount = this.accountGetFull(fpr);
      if (!existingAccount) {
        this.sessionDelete(tokenHash);
        this.sessionDeleteForFpr(fpr);
        return { ok: false, reason: "bad_token", message: "会话关联账号不存在，请重新认证" };
      }
      let effectiveDeviceId = "";
      let deviceCount = this.deviceCount(fpr);
      let deviceCreated = false;
      if (sessionDeviceId) {
        if (requestedDeviceId && requestedDeviceId !== sessionDeviceId) {
          return { ok: false, reason: "bad_token", message: "会话令牌与设备不匹配，请重新认证" };
        }
        if (!this.deviceGet(fpr, sessionDeviceId)) {
          this.sessionDelete(tokenHash);
          return { ok: false, reason: "bad_token", message: "会话关联设备已被移除，请重新认证" };
        }
        effectiveDeviceId = sessionDeviceId;
        const up = this.deviceUpsertInTx(fpr, effectiveDeviceId, deviceName, now, maxDevices);
        if (up.ok) deviceCount = up.deviceCount;
      } else if (requestedDeviceId) {
        const up = this.deviceUpsertInTx(fpr, requestedDeviceId, deviceName, now, maxDevices);
        if (!up.ok) {
          return { ok: false, reason: "too_many_devices" };
        }
        effectiveDeviceId = requestedDeviceId;
        deviceCount = up.deviceCount;
        deviceCreated = up.created;
        this.sessionUpdateDevice(tokenHash, effectiveDeviceId);
      }
      let effectiveDiscoverable = existingAccount.discoverable;
      if (discoverable !== undefined) {
        this.sql.exec(
          "UPDATE accounts SET discoverable = ?, updated_at = ? WHERE fingerprint = ?",
          discoverable ? 1 : 0,
          now,
          fpr,
        );
        effectiveDiscoverable = discoverable;
      }
      const bundleMeta = inspectStoredBundleMeta(existingAccount.bundle);
      const queued = this.queueCount(fpr, now, effectiveDeviceId);
      return {
        ok: true,
        discoverable: effectiveDiscoverable,
        deviceId: effectiveDeviceId,
        deviceCount,
        deviceCreated,
        bundleMeta,
        queued,
      };
    });
  }

  // ---------- 设备登记 ----------

  deviceList(fpr: string): DeviceRow[] {
    return this.sql
      .exec<{
        fingerprint: string;
        device_id: string;
        device_name: string;
        created_at: number;
        last_seen_at: number;
      }>(
        "SELECT fingerprint, device_id, device_name, created_at, last_seen_at FROM devices WHERE fingerprint = ? ORDER BY last_seen_at DESC, device_id ASC",
        fpr,
      )
      .toArray()
      .map((r) => ({
        fingerprint: r.fingerprint,
        deviceId: r.device_id,
        deviceName: r.device_name,
        createdAt: Number(r.created_at ?? 0),
        lastSeenAt: Number(r.last_seen_at ?? 0),
      }));
  }

  deviceGet(fpr: string, deviceId: string): DeviceRow | null {
    const rows = this.sql
      .exec<{
        fingerprint: string;
        device_id: string;
        device_name: string;
        created_at: number;
        last_seen_at: number;
        push_url: string;
        push_kind: string;
        last_push_at: number;
      }>(
        "SELECT fingerprint, device_id, device_name, created_at, last_seen_at, push_url, push_kind, last_push_at FROM devices WHERE fingerprint = ? AND device_id = ?",
        fpr,
        deviceId,
      )
      .toArray();
    if (rows.length === 0) return null;
    const r = rows[0];
    return {
      fingerprint: r.fingerprint,
      deviceId: r.device_id,
      deviceName: r.device_name,
      createdAt: Number(r.created_at ?? 0),
      lastSeenAt: Number(r.last_seen_at ?? 0),
      pushUrl: typeof r.push_url === "string" ? r.push_url : "",
      pushKind: typeof r.push_kind === "string" ? r.push_kind : "",
      lastPushAt: Number(r.last_push_at ?? 0),
    };
  }

  deviceSetPushWebhook(fpr: string, deviceId: string, pushUrl: string, pushKind: string): boolean {
    const existing = this.deviceGet(fpr, deviceId);
    if (!existing) return false;
    if (!pushUrl) {
      this.sql.exec(
        "UPDATE devices SET push_url = '', push_kind = '', last_push_at = 0 WHERE fingerprint = ? AND device_id = ?",
        fpr,
        deviceId,
      );
    } else {
      this.sql.exec(
        "UPDATE devices SET push_url = ?, push_kind = ? WHERE fingerprint = ? AND device_id = ?",
        pushUrl,
        pushKind,
        fpr,
        deviceId,
      );
    }
    return true;
  }

  /** 仅当设备当前登记的 push_url 与 push_kind 均与失效配置一致时清理（防覆盖新注册地址或协议切换） */
  deviceClearPushIfUrlMatches(fpr: string, deviceId: string, pushUrl: string, pushKind?: string): boolean {
    if (!deviceId || !pushUrl) return false;
    return this.runTransactionSync(() => {
      const dev = this.deviceGet(fpr, deviceId);
      if (!dev || dev.pushUrl !== pushUrl) return false;
      if (pushKind && dev.pushKind !== pushKind) return false;
      this.sql.exec(
        "UPDATE devices SET push_url = '', push_kind = '', last_push_at = 0 WHERE fingerprint = ? AND device_id = ? AND push_url = ? AND (? = '' OR push_kind = ?)",
        fpr,
        deviceId,
        pushUrl,
        pushKind ?? "",
        pushKind ?? "",
      );
      return true;
    });
  }

  /** 原子占位离线唤醒推送冷却窗口（最小 cooldownMs 毫秒），仅在允许触发时返回目标配置 */
  deviceClaimPushWakeup(
    fpr: string,
    deviceId: string,
    now: number,
    cooldownMs: number,
  ): { pushUrl: string; pushKind: string } | null {
    if (!deviceId) return null;
    return this.runTransactionSync(() => {
      const dev = this.deviceGet(fpr, deviceId);
      if (!dev || !dev.pushUrl) return null;
      const last = Number(dev.lastPushAt ?? 0);
      if (last > 0 && now - last < cooldownMs) return null;
      this.sql.exec(
        "UPDATE devices SET last_push_at = ? WHERE fingerprint = ? AND device_id = ?",
        now,
        fpr,
        deviceId,
      );
      return { pushUrl: dev.pushUrl, pushKind: dev.pushKind || "webhook" };
    });
  }

  deviceCount(fpr: string): number {
    const row = this.sql
      .exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM devices WHERE fingerprint = ?", fpr)
      .one();
    return Number(row?.cnt ?? 0);
  }

  deviceUpsert(
    fpr: string,
    deviceId: string,
    deviceName: string,
    now: number,
    maxDevices: number,
  ): DeviceUpsertResult {
    return this.runTransactionSync(() => this.deviceUpsertInTx(fpr, deviceId, deviceName, now, maxDevices));
  }

  deviceRename(fpr: string, deviceId: string, deviceName: string, now: number): boolean {
    const existing = this.deviceGet(fpr, deviceId);
    if (!existing) return false;
    this.sql.exec(
      "UPDATE devices SET device_name = ?, last_seen_at = ? WHERE fingerprint = ? AND device_id = ?",
      deviceName,
      now,
      fpr,
      deviceId,
    );
    return true;
  }

  deviceRevokeAtomic(fpr: string, deviceId: string): { ok: boolean; deviceCount: number } {
    return this.runTransactionSync(() => {
      const existing = this.deviceGet(fpr, deviceId);
      if (!existing) {
        return { ok: false, deviceCount: this.deviceCount(fpr) };
      }
      this.sql.exec(
        "UPDATE devices SET push_url = '', push_kind = '', last_push_at = 0 WHERE fingerprint = ? AND device_id = ?",
        fpr,
        deviceId,
      );
      this.sql.exec("DELETE FROM devices WHERE fingerprint = ? AND device_id = ?", fpr, deviceId);
      this.sql.exec("DELETE FROM sessions WHERE fingerprint = ? AND device_id = ?", fpr, deviceId);
      this.sql.exec("DELETE FROM queue WHERE to_fpr = ? AND to_device_id = ?", fpr, deviceId);
      return { ok: true, deviceCount: this.deviceCount(fpr) };
    });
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

  queueCount(toFpr: string, now: number, toDeviceId = ""): number {
    const row = this.sql
      .exec<{ cnt: number }>(
        "SELECT COUNT(*) AS cnt FROM queue WHERE to_fpr = ? AND to_device_id = ? AND expires_at >= ?",
        toFpr,
        toDeviceId,
        now,
      )
      .one();
    return Number(row?.cnt ?? 0);
  }

  queueHasBetween(toFpr: string, afterId: number, beforeId: number, now: number, toDeviceId = ""): boolean {
    if (beforeId <= afterId + 1) return false;
    const rows = this.sql
      .exec<{ present: number }>(
        "SELECT 1 AS present FROM queue WHERE to_fpr = ? AND to_device_id = ? AND expires_at >= ? AND id > ? AND id < ? LIMIT 1",
        toFpr,
        toDeviceId,
        now,
        afterId,
        beforeId,
      )
      .toArray();
    return rows.length > 0;
  }

  queuePush(
    item: QueuePushItem,
    limits: { queueMax: number; maxQueueBytesPerRecipient: number },
    now: number,
  ): QueuePushResult {
    const toDeviceId = item.toDeviceId ?? "";
    const fromDeviceId = item.fromDeviceId ?? "";
    const kind = item.kind ?? "msg";
    // 先清理该接收设备已过期记录，避免过期条目误占配额
    this.sql.exec(
      "DELETE FROM queue WHERE to_fpr = ? AND to_device_id = ? AND expires_at < ?",
      item.toFpr,
      toDeviceId,
      now,
    );

    // 幂等去重 (to_fpr, to_device_id, from_fpr, kind, msg_id)
    const existing = this.sql
      .exec<{ id: number }>(
        "SELECT id FROM queue WHERE to_fpr = ? AND to_device_id = ? AND from_fpr = ? AND kind = ? AND msg_id = ?",
        item.toFpr,
        toDeviceId,
        item.fromFpr,
        kind,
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
        "SELECT COUNT(*) AS cnt, COALESCE(SUM(byte_size), 0) AS total_bytes FROM queue WHERE to_fpr = ? AND to_device_id = ? AND expires_at >= ?",
        item.toFpr,
        toDeviceId,
        now,
      )
      .one();

    const currentCount = Number(stats?.cnt ?? 0);
    const currentBytes = Number(stats?.total_bytes ?? 0);
    if (currentCount >= limits.queueMax || currentBytes + byteSize > limits.maxQueueBytesPerRecipient) {
      return { ok: false, reason: "queue_full" };
    }

    this.sql.exec(
      `INSERT INTO queue (to_fpr, to_device_id, from_fpr, from_device_id, group_id, msg_id, blocks, byte_size, kind, created_at, expires_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      item.toFpr,
      toDeviceId,
      item.fromFpr,
      fromDeviceId,
      item.groupId,
      item.msgId,
      blocksJson,
      byteSize,
      kind,
      item.createdAt,
      item.expiresAt,
    );

    const inserted = this.sql
      .exec<{ id: number }>(
        "SELECT id FROM queue WHERE to_fpr = ? AND to_device_id = ? AND from_fpr = ? AND kind = ? AND msg_id = ?",
        item.toFpr,
        toDeviceId,
        item.fromFpr,
        kind,
        item.msgId,
      )
      .one();
    return { ok: true, id: Number(inserted.id), duplicate: false };
  }

  /**
   * 原子批量入队（供群聊/多设备扇出/自同步投递使用）：
   * - 默认严格模式：任一目标设备满队即全批回滚返回 queue_full。
   * - allowPartialPerRecipient=true 时：按收件人聚合，若某收件人至少有一台目标设备可接收（含重复行），
   *   跳过其满队旧设备；仅当某收件人全部目标设备均满队时才全批原子回滚返回 queue_full。
   */
  queuePushBatchAtomic(
    items: QueuePushItem[],
    limits: { queueMax: number; maxQueueBytesPerRecipient: number },
    now: number,
    options?: { allowPartialPerRecipient?: boolean },
  ): QueueBatchPushResult {
    if (items.length === 0) {
      return { ok: true, results: [] };
    }
    const allowPartial = options?.allowPartialPerRecipient === true;
    const dedupedItems: Array<QueuePushItem & { toDeviceId: string; fromDeviceId: string; kind: "msg" | "sync" }> = [];
    const seenTargets = new Set<string>();
    for (const item of items) {
      const toDeviceId = item.toDeviceId ?? "";
      const key = `${item.toFpr}|${toDeviceId}`;
      if (seenTargets.has(key)) continue;
      seenTargets.add(key);
      dedupedItems.push({
        ...item,
        toDeviceId,
        fromDeviceId: item.fromDeviceId ?? "",
        kind: item.kind ?? "msg",
      });
    }

    return this.runTransactionSync(() => {
      const plans: Array<
        | { kind: "duplicate"; toFpr: string; toDeviceId: string; id: number; createdAt: number }
        | { kind: "insert"; item: (typeof dedupedItems)[number]; blocksJson: string; byteSize: number }
      > = [];
      const acceptedByRecipient = new Map<string, number>();
      const firstFullDeviceByRecipient = new Map<string, string>();
      const recipientOrder: string[] = [];

      // 阶段 1：先清理过期并完成所有目标设备的去重与配额预检（绝不在预检阶段写入新行）
      for (const item of dedupedItems) {
        if (!acceptedByRecipient.has(item.toFpr)) {
          acceptedByRecipient.set(item.toFpr, 0);
          recipientOrder.push(item.toFpr);
        }
        this.sql.exec(
          "DELETE FROM queue WHERE to_fpr = ? AND to_device_id = ? AND expires_at < ?",
          item.toFpr,
          item.toDeviceId,
          now,
        );
        const existing = this.sql
          .exec<{ id: number; created_at: number }>(
            "SELECT id, created_at FROM queue WHERE to_fpr = ? AND to_device_id = ? AND from_fpr = ? AND kind = ? AND msg_id = ?",
            item.toFpr,
            item.toDeviceId,
            item.fromFpr,
            item.kind,
            item.msgId,
          )
          .toArray();
        if (existing.length > 0) {
          plans.push({
            kind: "duplicate",
            toFpr: item.toFpr,
            toDeviceId: item.toDeviceId,
            id: Number(existing[0].id),
            createdAt: Number(existing[0].created_at ?? now),
          });
          acceptedByRecipient.set(item.toFpr, (acceptedByRecipient.get(item.toFpr) ?? 0) + 1);
          continue;
        }
        const blocksJson = JSON.stringify(item.blocks);
        const byteSize = encoder.encode(blocksJson).byteLength;
        const stats = this.sql
          .exec<{ cnt: number; total_bytes: number }>(
            "SELECT COUNT(*) AS cnt, COALESCE(SUM(byte_size), 0) AS total_bytes FROM queue WHERE to_fpr = ? AND to_device_id = ? AND expires_at >= ?",
            item.toFpr,
            item.toDeviceId,
            now,
          )
          .one();
        const currentCount = Number(stats?.cnt ?? 0);
        const currentBytes = Number(stats?.total_bytes ?? 0);
        if (currentCount >= limits.queueMax || currentBytes + byteSize > limits.maxQueueBytesPerRecipient) {
          if (!allowPartial) {
            return { ok: false, reason: "queue_full", fullRecipient: item.toFpr, fullDeviceId: item.toDeviceId };
          }
          if (!firstFullDeviceByRecipient.has(item.toFpr)) {
            firstFullDeviceByRecipient.set(item.toFpr, item.toDeviceId);
          }
          continue;
        }
        plans.push({ kind: "insert", item, blocksJson, byteSize });
        acceptedByRecipient.set(item.toFpr, (acceptedByRecipient.get(item.toFpr) ?? 0) + 1);
      }

      if (allowPartial) {
        for (const recipient of recipientOrder) {
          if ((acceptedByRecipient.get(recipient) ?? 0) === 0) {
            return {
              ok: false,
              reason: "queue_full",
              fullRecipient: recipient,
              fullDeviceId: firstFullDeviceByRecipient.get(recipient) ?? "",
            };
          }
        }
      }

      // 阶段 2：校验通过后在同一事务内一次性插入全部可接收槽位
      const results: Array<{ toFpr: string; toDeviceId: string; id: number; duplicate: boolean; createdAt: number }> = [];
      for (const plan of plans) {
        if (plan.kind === "duplicate") {
          results.push({
            toFpr: plan.toFpr,
            toDeviceId: plan.toDeviceId,
            id: plan.id,
            duplicate: true,
            createdAt: plan.createdAt,
          });
          continue;
        }
        this.sql.exec(
          `INSERT INTO queue (to_fpr, to_device_id, from_fpr, from_device_id, group_id, msg_id, blocks, byte_size, kind, created_at, expires_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          plan.item.toFpr,
          plan.item.toDeviceId,
          plan.item.fromFpr,
          plan.item.fromDeviceId,
          plan.item.groupId,
          plan.item.msgId,
          plan.blocksJson,
          plan.byteSize,
          plan.item.kind,
          plan.item.createdAt,
          plan.item.expiresAt,
        );
        const inserted = this.sql
          .exec<{ id: number }>(
            "SELECT id FROM queue WHERE to_fpr = ? AND to_device_id = ? AND from_fpr = ? AND kind = ? AND msg_id = ?",
            plan.item.toFpr,
            plan.item.toDeviceId,
            plan.item.fromFpr,
            plan.item.kind,
            plan.item.msgId,
          )
          .one();
        results.push({
          toFpr: plan.item.toFpr,
          toDeviceId: plan.item.toDeviceId,
          id: Number(inserted.id),
          duplicate: false,
          createdAt: plan.item.createdAt,
        });
      }
      return { ok: true, results };
    });
  }

  /** 查询给定队列 ID 中当前仍存在且未过期的记录，用于回收在途窗口中已过期的槽位 */
  queueExistingIds(toFpr: string, ids: number[], now: number, toDeviceId = ""): Set<number> {
    const valid = [...new Set(ids.filter((id) => Number.isSafeInteger(id) && id > 0))];
    const live = new Set<number>();
    if (valid.length === 0) return live;
    const CHUNK = 64;
    for (let i = 0; i < valid.length; i += CHUNK) {
      const slice = valid.slice(i, i + CHUNK);
      const placeholders = slice.map(() => "?").join(", ");
      const rows = this.sql
        .exec<{ id: number }>(
          `SELECT id FROM queue WHERE to_fpr = ? AND to_device_id = ? AND expires_at >= ? AND id IN (${placeholders})`,
          toFpr,
          toDeviceId,
          now,
          ...slice,
        )
        .toArray();
      for (const r of rows) live.add(Number(r.id));
    }
    return live;
  }

  queuePeekAfter(toFpr: string, afterId: number, limit: number, now: number, toDeviceId = ""): QueuedRelayRow[] {
    const cap = Math.max(1, Math.min(256, Math.floor(limit)));
    const rows = this.sql
      .exec<{
        id: number;
        to_device_id: string;
        from_fpr: string;
        from_device_id: string;
        group_id: string | null;
        msg_id: string;
        blocks: string;
        kind: string;
        created_at: number;
      }>(
        `SELECT id, to_device_id, from_fpr, from_device_id, group_id, msg_id, blocks, kind, created_at
         FROM queue
         WHERE to_fpr = ? AND to_device_id = ? AND expires_at >= ? AND id > ?
         ORDER BY id ASC
         LIMIT ?`,
        toFpr,
        toDeviceId,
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
        toDeviceId: r.to_device_id ?? "",
        fromFpr: r.from_fpr,
        fromDeviceId: r.from_device_id ?? "",
        groupId: r.group_id ?? null,
        msgId: r.msg_id,
        blocks,
        kind: r.kind === "sync" ? "sync" : "msg",
        createdAt: Number(r.created_at ?? 0),
      };
    });
  }

  queueAck(toFpr: string, ids: number[], now = Date.now(), toDeviceId = ""): number {
    return this.queueAckWithReceipts(toFpr, ids, now, toDeviceId).deleted;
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

  /** 删除已确认队列项（严格按 to_fpr + to_device_id 隔离）并在同一事务内计算可回推给发送方的送达回执 */
  queueAckWithReceipts(
    toFpr: string,
    ids: number[],
    now = Date.now(),
    toDeviceId = "",
  ): { deleted: number; delivered: DeliveredReceipt[] } {
    if (ids.length === 0) return { deleted: 0, delivered: [] };
    return this.runTransactionSync(() => {
      const seen = new Set<number>();
      let deleted = 0;
      const ackedRows: Array<{
        fromFpr: string;
        groupId: string | null;
        msgId: string;
        notifySender: boolean;
        kind: "msg" | "sync";
      }> = [];
      for (const rawId of ids) {
        if (!Number.isSafeInteger(rawId) || rawId <= 0 || seen.has(rawId)) continue;
        seen.add(rawId);
        const rows = this.sql
          .exec<{ from_fpr: string; group_id: string | null; msg_id: string; notify_sender: number; kind: string }>(
            "SELECT from_fpr, group_id, msg_id, notify_sender, kind FROM queue WHERE to_fpr = ? AND to_device_id = ? AND id = ?",
            toFpr,
            toDeviceId,
            rawId,
          )
          .toArray();
        if (rows.length > 0) {
          this.sql.exec(
            "DELETE FROM queue WHERE to_fpr = ? AND to_device_id = ? AND id = ?",
            toFpr,
            toDeviceId,
            rawId,
          );
          deleted += 1;
          ackedRows.push({
            fromFpr: rows[0].from_fpr,
            groupId: rows[0].group_id ?? null,
            msgId: rows[0].msg_id,
            notifySender: Number(rows[0].notify_sender ?? 0) !== 0,
            kind: rows[0].kind === "sync" ? "sync" : "msg",
          });
        }
      }

      const delivered: DeliveredReceipt[] = [];
      const emitted = new Set<string>();
      for (const row of ackedRows) {
        if (row.kind !== "msg" || !row.notifySender) continue;
        // 清除同收件人其他兄弟设备上的 notify_sender，保证多设备只回推一次 delivered
        if (row.groupId === null) {
          this.sql.exec(
            "UPDATE queue SET notify_sender = 0 WHERE from_fpr = ? AND to_fpr = ? AND group_id IS NULL AND msg_id = ? AND kind = 'msg'",
            row.fromFpr,
            toFpr,
            row.msgId,
          );
        } else {
          this.sql.exec(
            "UPDATE queue SET notify_sender = 0 WHERE from_fpr = ? AND to_fpr = ? AND group_id = ? AND msg_id = ? AND kind = 'msg'",
            row.fromFpr,
            toFpr,
            row.groupId,
            row.msgId,
          );
        }
        const to = row.groupId ?? toFpr;
        const key = `${row.fromFpr}|${to}|${row.msgId}`;
        if (emitted.has(key)) continue;
        if (row.groupId !== null) {
          const remaining = this.sql
            .exec<{ present: number }>(
              "SELECT 1 AS present FROM queue WHERE from_fpr = ? AND group_id = ? AND msg_id = ? AND kind = 'msg' AND notify_sender = 1 AND expires_at >= ? LIMIT 1",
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

  sessionPut(tokenHash: string, fpr: string, now: number, deviceId = ""): void {
    this.sql.exec(
      "INSERT OR REPLACE INTO sessions (token_hash, fingerprint, device_id, created_at) VALUES (?, ?, ?, ?)",
      tokenHash,
      fpr,
      deviceId,
      now,
    );
  }

  sessionGet(tokenHash: string): { fingerprint: string; deviceId: string } | null {
    if (!tokenHash) return null;
    const rows = this.sql
      .exec<{ fingerprint: string; device_id: string }>(
        "SELECT fingerprint, device_id FROM sessions WHERE token_hash = ?",
        tokenHash,
      )
      .toArray();
    if (rows.length === 0) return null;
    return { fingerprint: rows[0].fingerprint, deviceId: rows[0].device_id ?? "" };
  }

  sessionUpdateDevice(tokenHash: string, deviceId: string): void {
    this.sql.exec("UPDATE sessions SET device_id = ? WHERE token_hash = ?", deviceId, tokenHash);
  }

  sessionGetFpr(tokenHash: string): string | null {
    return this.sessionGet(tokenHash)?.fingerprint ?? null;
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

  // ---------- 离线队列水位与加密大对象旁路 ----------

  queueUsage(fpr: string, now: number, deviceId = ""): { count: number; bytes: number } {
    this.sql.exec("DELETE FROM queue WHERE to_fpr = ? AND to_device_id = ? AND expires_at < ?", fpr, deviceId, now);
    const row = this.sql
      .exec<{ cnt: number; total_bytes: number }>(
        "SELECT COUNT(*) AS cnt, COALESCE(SUM(byte_size), 0) AS total_bytes FROM queue WHERE to_fpr = ? AND to_device_id = ? AND expires_at >= ?",
        fpr,
        deviceId,
        now,
      )
      .one();
    return {
      count: Number(row?.cnt ?? 0),
      bytes: Number(row?.total_bytes ?? 0),
    };
  }

  blobPut(meta: BlobMetaRow): void {
    this.sql.exec(
      "INSERT OR REPLACE INTO blobs (blob_id, uploader_fpr, size, sha256, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)",
      meta.blobId,
      meta.uploaderFpr,
      meta.size,
      meta.sha256,
      meta.createdAt,
      meta.expiresAt,
    );
  }

  /**
   * 原子预占加密大对象配额（含单账号与全局总量上限），杜绝并发 POST /blobs 绕过配额（TOCTOU）。
   * 返回允许写入的最大字节预算；配额不足返回 null。
   */
  blobReserveQuota(opts: {
    blobId: string;
    uploaderFpr: string;
    requestedSize: number | null;
    maxSingleBytes: number;
    maxBlobsPerUploader: number;
    maxBytesPerUploader: number;
    maxTotalBytes: number;
    now: number;
    reservationTtlMs: number;
  }): { allowedMaxBytes: number } | null {
    return this.runTransactionSync(() => {
      const up = this.blobUsageByUploader(opts.uploaderFpr, opts.now);
      if (up.count >= opts.maxBlobsPerUploader || up.bytes >= opts.maxBytesPerUploader) {
        return null;
      }
      const totalBytes = this.blobTotalBytes(opts.now);
      if (totalBytes >= opts.maxTotalBytes) {
        return null;
      }
      const remUp = opts.maxBytesPerUploader - up.bytes;
      const remTotal = opts.maxTotalBytes - totalBytes;
      const allowedMaxBytes = Math.min(opts.maxSingleBytes, remUp, remTotal);
      if (allowedMaxBytes <= 0) {
        return null;
      }
      const reserveBytes = opts.requestedSize !== null ? opts.requestedSize : allowedMaxBytes;
      if (reserveBytes <= 0 || reserveBytes > allowedMaxBytes) {
        return null;
      }
      this.sql.exec(
        "INSERT INTO blobs (blob_id, uploader_fpr, size, sha256, created_at, expires_at) VALUES (?, ?, ?, '', ?, ?)",
        opts.blobId,
        opts.uploaderFpr,
        reserveBytes,
        opts.now,
        opts.now + opts.reservationTtlMs,
      );
      return { allowedMaxBytes: opts.requestedSize !== null ? opts.requestedSize : allowedMaxBytes };
    });
  }

  blobTouchReservation(blobId: string, expiresAt: number): void {
    this.sql.exec(
      "UPDATE blobs SET expires_at = ? WHERE blob_id = ? AND sha256 = ''",
      expiresAt,
      blobId,
    );
  }

  blobExpireNow(blobId: string): void {
    this.sql.exec("UPDATE blobs SET expires_at = 0 WHERE blob_id = ?", blobId);
  }

  blobFinalize(blobId: string, size: number, sha256: string, expiresAt: number): boolean {
    return this.runTransactionSync(() => {
      const existing = this.blobGet(blobId);
      if (!existing) return false;
      this.sql.exec(
        "UPDATE blobs SET size = ?, sha256 = ?, expires_at = ? WHERE blob_id = ?",
        size,
        sha256,
        expiresAt,
        blobId,
      );
      return true;
    });
  }

  blobGet(blobId: string): BlobMetaRow | null {
    const rows = this.sql
      .exec<{
        blob_id: string;
        uploader_fpr: string;
        size: number;
        sha256: string;
        created_at: number;
        expires_at: number;
      }>(
        "SELECT blob_id, uploader_fpr, size, sha256, created_at, expires_at FROM blobs WHERE blob_id = ?",
        blobId,
      )
      .toArray();
    if (rows.length === 0) return null;
    const r = rows[0];
    return {
      blobId: r.blob_id,
      uploaderFpr: r.uploader_fpr,
      size: Number(r.size ?? 0),
      sha256: r.sha256,
      createdAt: Number(r.created_at ?? 0),
      expiresAt: Number(r.expires_at ?? 0),
    };
  }

  blobDelete(blobId: string): void {
    this.sql.exec("DELETE FROM blobs WHERE blob_id = ?", blobId);
  }

  blobUsageByUploader(uploaderFpr: string, now: number): { count: number; bytes: number } {
    const row = this.sql
      .exec<{ cnt: number; total_bytes: number }>(
        "SELECT COUNT(*) AS cnt, COALESCE(SUM(size), 0) AS total_bytes FROM blobs WHERE uploader_fpr = ? AND expires_at > ?",
        uploaderFpr,
        now,
      )
      .one();
    return {
      count: Number(row?.cnt ?? 0),
      bytes: Number(row?.total_bytes ?? 0),
    };
  }

  blobTotalBytes(now: number): number {
    const row = this.sql
      .exec<{ total_bytes: number }>(
        "SELECT COALESCE(SUM(size), 0) AS total_bytes FROM blobs WHERE expires_at > ?",
        now,
      )
      .one();
    return Number(row?.total_bytes ?? 0);
  }

  blobListExpired(now: number, limit = 100): string[] {
    return this.sql
      .exec<{ blob_id: string }>(
        "SELECT blob_id FROM blobs WHERE expires_at <= ? ORDER BY expires_at ASC LIMIT ?",
        now,
        limit,
      )
      .toArray()
      .map((r) => r.blob_id);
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
    if (Number(n?.cnt ?? 0) > 0) return true;
    const b = this.sql.exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM blobs").one();
    return Number(b?.cnt ?? 0) > 0;
  }
}
