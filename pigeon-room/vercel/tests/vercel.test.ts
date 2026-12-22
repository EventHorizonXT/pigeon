import * as openpgp from "openpgp";
import { beforeAll, describe, expect, it } from "vitest";
import { MemoryRoomStore, RoomEngine, authPayload, parseRoomConfig } from "../src/core/index";
import { createVercelRoomHandler, resolveRedisKeyPrefix } from "../src/handler";
import { UpstashRedisStore } from "../src/redis-store";

interface User {
  fpr: string;
  pub: string;
  priv: openpgp.PrivateKey;
}

async function makeUser(name: string): Promise<User> {
  const { privateKey, publicKey } = await openpgp.generateKey({
    type: "curve25519",
    userIDs: [{ name, email: `${name}@example.com` }],
    format: "armored",
  });
  const priv = await openpgp.readPrivateKey({ armoredKey: privateKey });
  const pub = await openpgp.readKey({ armoredKey: publicKey });
  return { fpr: pub.getFingerprint().toLowerCase(), pub: publicKey, priv };
}

async function sign(user: User, kind: "pigeon-room-join" | "pigeon-room-auth", nonce: string): Promise<string> {
  const msg = await openpgp.createMessage({ binary: authPayload(kind, user.fpr, nonce) });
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

/** 模拟 Upstash REST 端点的内存 Redis 实现（覆盖所有命令、v1 队列懒回填与新版原子 Lua 脚本） */
function createMockUpstashFetch(opts?: {
  seed?: (state: {
    strings: Map<string, string>;
    hashes: Map<string, Map<string, string>>;
    sets: Map<string, Set<string>>;
    zsets: Map<string, Map<string, number>>;
    counters: Map<string, number>;
  }) => void;
  stats?: {
    peekEvalCalls: number;
    peekDataBodyReads: number;
    peekJsonDecodes: number;
  };
}): typeof fetch {
  const strings = new Map<string, string>();
  const hashes = new Map<string, Map<string, string>>();
  const sets = new Map<string, Set<string>>();
  const zsets = new Map<string, Map<string, number>>();
  const counters = new Map<string, number>();
  opts?.seed?.({ strings, hashes, sets, zsets, counters });

  const getHash = (k: string) => {
    if (!hashes.has(k)) hashes.set(k, new Map());
    return hashes.get(k)!;
  };
  const getZset = (k: string) => {
    if (!zsets.has(k)) zsets.set(k, new Map());
    return zsets.get(k)!;
  };
  const zrangeAsc = (k: string): string[] => {
    const map = zsets.get(k);
    if (!map) return [];
    return [...map.entries()].sort((a, b) => a[1] - b[1]).map(([m]) => m);
  };

  const exec = (cmd: Array<string | number>): unknown => {
    const op = String(cmd[0]).toUpperCase();
    switch (op) {
      case "SET":
        strings.set(String(cmd[1]), String(cmd[2]));
        return "OK";
      case "GET":
        return strings.get(String(cmd[1])) ?? null;
      case "DEL": {
        let count = 0;
        for (const k of cmd.slice(1).map(String)) {
          if (strings.delete(k) || hashes.delete(k) || sets.delete(k) || zsets.delete(k)) count++;
        }
        return count;
      }
      case "HGET":
        return hashes.get(String(cmd[1]))?.get(String(cmd[2])) ?? null;
      case "HSET": {
        getHash(String(cmd[1])).set(String(cmd[2]), String(cmd[3]));
        return 1;
      }
      case "HGETALL": {
        const map = hashes.get(String(cmd[1]));
        if (!map) return [];
        const flat: string[] = [];
        for (const [k, v] of map.entries()) flat.push(k, v);
        return flat;
      }
      case "HDEL": {
        const map = hashes.get(String(cmd[1]));
        if (!map) return 0;
        let removed = 0;
        for (const field of cmd.slice(2).map(String)) {
          if (map.delete(field)) removed++;
        }
        return removed;
      }
      case "SADD": {
        const key = String(cmd[1]);
        if (!sets.has(key)) sets.set(key, new Set());
        sets.get(key)!.add(String(cmd[2]));
        return 1;
      }
      case "SMEMBERS":
        return [...(sets.get(String(cmd[1])) ?? [])];
      case "EXPIRE":
        return 1;
      case "ZADD": {
        getZset(String(cmd[1])).set(String(cmd[3]), Number(cmd[2]));
        return 1;
      }
      case "ZREM":
        return zsets.get(String(cmd[1]))?.delete(String(cmd[2])) ? 1 : 0;
      case "ZREMRANGEBYSCORE": {
        const map = zsets.get(String(cmd[1]));
        if (!map) return 0;
        const max = Number(cmd[3]);
        let removed = 0;
        for (const [m, s] of map.entries()) {
          if (s <= max) {
            map.delete(m);
            removed++;
          }
        }
        return removed;
      }
      case "ZRANGEBYSCORE": {
        const map = zsets.get(String(cmd[1]));
        if (!map) return [];
        const min = Number(cmd[2]);
        const out: string[] = [];
        for (const [m, s] of map.entries()) {
          if (s >= min) out.push(m);
        }
        return out;
      }
      case "EVAL": {
        const script = String(cmd[1]);
        const numKeys = Number(cmd[2]);
        const keys = cmd.slice(3, 3 + numKeys).map(String);
        const argv = cmd.slice(3 + numKeys).map(String);

        if (script.includes("TAG:NONCE_CONSUME")) {
          const val = strings.get(keys[0]);
          if (!val) return 0;
          strings.delete(keys[0]);
          return Number(val) >= Number(argv[0]) ? 1 : 0;
        }
        if (script.includes("TAG:MEMBER_JOIN_OR_PENDING")) {
          const membersMap = getHash(keys[0]);
          const pendingMap = getHash(keys[1]);
          const decisionsMap = getHash(keys[2]);
          const userPendingKey = keys[3];
          const fpr = argv[0];
          const incoming = JSON.parse(argv[1]) as Record<string, unknown>;
          const mode = argv[2];
          const maxMembers = Number(argv[3]);
          const joinApproval = argv[4] === "1";
          const isEnvOwner = argv[5] === "1";
          const hasEnvAdmins = argv[6] === "1";
          const pendingObj = JSON.parse(argv[7]) as Record<string, unknown>;
          const maxPending = Number(argv[8]);
          const pendingTokenHash = argv[9];
          const pendingTokenKey = argv[10];
          const pendingSessionPrefix = argv[11];
          const now = Number(argv[12]);

          const clearPendingFor = (targetFpr: string) => {
            pendingMap.delete(targetFpr);
            decisionsMap.delete(targetFpr);
            const uKey = `${pendingSessionPrefix}u:${targetFpr}`;
            const oldHashes = sets.get(uKey);
            if (oldHashes) {
              for (const h of oldHashes) strings.delete(`${pendingSessionPrefix}${h}`);
            }
            sets.delete(uKey);
          };

          let validPendingCount = 0;
          for (const [pfpr, raw] of [...pendingMap.entries()]) {
            try {
              const dec = JSON.parse(raw) as { expiresAt?: number };
              if (Number(dec.expiresAt ?? 0) < now) pendingMap.delete(pfpr);
              else validPendingCount++;
            } catch {
              pendingMap.delete(pfpr);
            }
          }
          for (const [dfpr, raw] of [...decisionsMap.entries()]) {
            try {
              const dec = JSON.parse(raw) as { expiresAt?: number };
              if (Number(dec.expiresAt ?? 0) < now) decisionsMap.delete(dfpr);
            } catch {
              decisionsMap.delete(dfpr);
            }
          }

          const existingRaw = membersMap.get(fpr);
          if (existingRaw) {
            const existing = JSON.parse(existingRaw) as Record<string, unknown>;
            existing.publicKey = incoming.publicKey;
            if (incoming.bundle !== null && incoming.bundle !== undefined) existing.bundle = incoming.bundle;
            existing.updatedAt = incoming.updatedAt;
            if (isEnvOwner) existing.role = "owner";
            else if (!existing.role) existing.role = "member";
            existing.gen = (Number(existing.gen) || 1) + 1;
            const encoded = JSON.stringify(existing);
            membersMap.set(fpr, encoded);
            clearPendingFor(fpr);
            return ["updated", encoded];
          }

          if (membersMap.size >= maxMembers) return ["room_full", ""];

          const isFoundingOwner = mode === "group" && !hasEnvAdmins && membersMap.size === 0;
          if (!joinApproval || isEnvOwner || isFoundingOwner) {
            incoming.gen = 1;
            incoming.role = mode === "group" && (isEnvOwner || isFoundingOwner) ? "owner" : "member";
            const encoded = JSON.stringify(incoming);
            membersMap.set(fpr, encoded);
            clearPendingFor(fpr);
            return ["inserted", encoded];
          }

          if (!pendingMap.has(fpr) && validPendingCount >= maxPending) {
            return ["pending_full", ""];
          }

          const prevPendingRaw = pendingMap.get(fpr);
          if (prevPendingRaw) {
            try {
              const prevPending = JSON.parse(prevPendingRaw) as { requestedAt?: number };
              if (typeof prevPending.requestedAt === "number") {
                pendingObj.requestedAt = Math.max(Number(pendingObj.requestedAt ?? 0), prevPending.requestedAt + 1);
              }
            } catch {
              // ignore malformed previous entry
            }
          }
          const encodedPending = JSON.stringify(pendingObj);
          pendingMap.set(fpr, encodedPending);
          decisionsMap.delete(fpr);
          const oldHashes = sets.get(userPendingKey);
          if (oldHashes) {
            for (const h of oldHashes) strings.delete(`${pendingSessionPrefix}${h}`);
          }
          sets.delete(userPendingKey);
          strings.set(pendingTokenKey, fpr);
          sets.set(userPendingKey, new Set([pendingTokenHash]));
          return ["pending", encodedPending];
        }
        if (script.includes("TAG:MEMBER_JOIN")) {
          const map = getHash(keys[0]);
          const fpr = argv[0];
          const incoming = JSON.parse(argv[1]) as Record<string, unknown>;
          const maxMembers = Number(argv[2]);
          const existingRaw = map.get(fpr);
          if (existingRaw) {
            const existing = JSON.parse(existingRaw) as Record<string, unknown>;
            existing.publicKey = incoming.publicKey;
            if (incoming.bundle !== null && incoming.bundle !== undefined) existing.bundle = incoming.bundle;
            existing.updatedAt = incoming.updatedAt;
            if (incoming.role === "owner") existing.role = "owner";
            else if (!existing.role) existing.role = "member";
            existing.gen = (Number(existing.gen) || 1) + 1;
            const encoded = JSON.stringify(existing);
            map.set(fpr, encoded);
            return ["updated", encoded];
          }
          if (map.size >= maxMembers) return ["room_full", ""];
          incoming.gen = 1;
          if (!incoming.role) incoming.role = "member";
          const encoded = JSON.stringify(incoming);
          map.set(fpr, encoded);
          return ["inserted", encoded];
        }
        if (script.includes("TAG:MEMBER_SET_ROLE\n")) {
          const map = getHash(keys[0]);
          const existingRaw = map.get(argv[0]);
          if (!existingRaw) return ["not_found", ""];
          const existing = JSON.parse(existingRaw) as Record<string, unknown>;
          existing.role = argv[1];
          const encoded = JSON.stringify(existing);
          map.set(argv[0], encoded);
          return ["updated", encoded];
        }
        const modEffectiveRole = (
          m: Record<string, unknown>,
          policy: { mode: string; fixedOwners: string[] | null },
        ): string => {
          if (policy.mode !== "group") return "member";
          if (policy.fixedOwners !== null && policy.fixedOwners.length > 0) {
            if (policy.fixedOwners.includes(String(m.fingerprint))) return "owner";
            return m.role === "admin" ? "admin" : "member";
          }
          return m.role === "owner" || m.role === "admin" ? String(m.role) : "member";
        };
        const modActorAllowed = (
          actorFpr: string,
          policy: { allowedFprs?: string[] | null },
        ): boolean => !policy.allowedFprs || policy.allowedFprs.includes(actorFpr);
        const modPickSuccessor = (all: Array<Record<string, unknown>>): Record<string, unknown> | null => {
          if (all.some((m) => m.role === "owner")) return null;
          const sorted = [...all].sort((a, b) => {
            const diff = Number(a.joinedAt ?? 0) - Number(b.joinedAt ?? 0);
            if (diff !== 0) return diff;
            const fa = String(a.fingerprint ?? "");
            const fb = String(b.fingerprint ?? "");
            return fa < fb ? -1 : fa > fb ? 1 : 0;
          });
          return sorted.find((m) => m.role === "admin") ?? sorted[0] ?? null;
        };

        if (script.includes("TAG:MEMBER_SET_ROLE_ATOMIC")) {
          const map = getHash(keys[0]);
          const actorFpr = argv[0];
          const targetFpr = argv[1];
          const nextRole = argv[2];
          const policy = JSON.parse(argv[3]) as {
            mode: string;
            fixedOwners: string[] | null;
            allowedFprs?: string[] | null;
          };
          if (policy.mode !== "group" || !modActorAllowed(actorFpr, policy)) return ["forbidden", ""];
          if (nextRole !== "admin" && nextRole !== "member") return ["bad_role", ""];
          if (actorFpr === targetFpr) return ["cannot_change_self_role", ""];
          const actorRaw = map.get(actorFpr);
          if (!actorRaw) return ["not_member", ""];
          if (modEffectiveRole(JSON.parse(actorRaw) as Record<string, unknown>, policy) !== "owner") {
            return ["forbidden", ""];
          }
          const targetRaw = map.get(targetFpr);
          if (!targetRaw) return ["unknown_member", ""];
          if (policy.fixedOwners !== null && policy.fixedOwners.includes(targetFpr)) {
            return ["cannot_demote_env_owner", ""];
          }
          const target = JSON.parse(targetRaw) as Record<string, unknown>;
          if (modEffectiveRole(target, policy) === "owner") return ["forbidden", ""];
          target.role = nextRole;
          const encoded = JSON.stringify(target);
          map.set(targetFpr, encoded);
          return ["updated", encoded];
        }
        if (script.includes("TAG:RECONCILE_OWNERS")) {
          const map = getHash(keys[0]);
          const policy = JSON.parse(argv[0]) as { mode: string; fixedOwners: string[] | null };
          const all = [...map.entries()].map(([k, r]) => {
            const m = JSON.parse(r) as Record<string, unknown>;
            if (!m.role) m.role = "member";
            if (!m.fingerprint) m.fingerprint = k;
            return m;
          });
          if (policy.mode !== "group") {
            for (const m of all) {
              if (m.role !== "member") {
                m.role = "member";
                map.set(String(m.fingerprint), JSON.stringify(m));
              }
            }
          } else if (policy.fixedOwners !== null && policy.fixedOwners.length > 0) {
            for (const m of all) {
              const fpr = String(m.fingerprint);
              if (policy.fixedOwners.includes(fpr)) {
                if (m.role !== "owner") {
                  m.role = "owner";
                  map.set(fpr, JSON.stringify(m));
                }
              } else if (m.role === "owner") {
                m.role = "member";
                map.set(fpr, JSON.stringify(m));
              }
            }
          } else {
            const owners = all
              .filter((m) => m.role === "owner")
              .sort((a, b) => {
                const diff = Number(a.joinedAt ?? 0) - Number(b.joinedAt ?? 0);
                if (diff !== 0) return diff;
                const fa = String(a.fingerprint ?? "");
                const fb = String(b.fingerprint ?? "");
                return fa < fb ? -1 : fa > fb ? 1 : 0;
              });
            if (owners.length > 1) {
              const keepFpr = String(owners[0].fingerprint);
              for (const extra of owners.slice(1)) {
                if (String(extra.fingerprint) !== keepFpr) {
                  extra.role = "admin";
                  map.set(String(extra.fingerprint), JSON.stringify(extra));
                }
              }
            } else {
              const pick = modPickSuccessor(all);
              if (pick) {
                pick.role = "owner";
                map.set(String(pick.fingerprint), JSON.stringify(pick));
              }
            }
          }
          return all.map((m) => JSON.stringify(m));
        }
        if (script.includes("TAG:MEMBER_KICK_ATOMIC")) {
          const membersMap = getHash(keys[0]);
          const actorFpr = argv[0];
          const targetFpr = argv[1];
          const policy = JSON.parse(argv[2]) as {
            mode: string;
            fixedOwners: string[] | null;
            allowedFprs?: string[] | null;
          };
          const sessionPrefix = argv[3];
          const pendingSessionPrefix = argv[4];
          if (policy.mode !== "group" || !modActorAllowed(actorFpr, policy)) return "forbidden";
          if (actorFpr === targetFpr) return "cannot_kick_self";
          const actorRaw = membersMap.get(actorFpr);
          if (!actorRaw) return "not_member";
          const actorRole = modEffectiveRole(JSON.parse(actorRaw) as Record<string, unknown>, policy);
          if (actorRole !== "owner" && actorRole !== "admin") return "forbidden";
          const targetRaw = membersMap.get(targetFpr);
          if (!targetRaw) return "unknown_member";
          if (policy.fixedOwners !== null && policy.fixedOwners.includes(targetFpr)) {
            return "cannot_kick_env_owner";
          }
          const targetRole = modEffectiveRole(JSON.parse(targetRaw) as Record<string, unknown>, policy);
          if (actorRole === "admin" && targetRole !== "member") return "forbidden";
          if (actorRole === "owner" && targetRole === "owner") return "forbidden";
          membersMap.delete(targetFpr);
          zsets.get(keys[1])?.delete(targetFpr);
          zsets.delete(keys[2]);
          hashes.delete(keys[3]);
          zsets.delete(keys[5]);
          hashes.delete(keys[6]);
          hashes.delete(keys[7]);
          const sess = sets.get(keys[4]);
          if (sess) {
            for (const h of sess) strings.delete(`${sessionPrefix}${h}`);
          }
          sets.delete(keys[4]);
          if (keys[8]) hashes.get(keys[8])?.delete(targetFpr);
          if (keys[9]) hashes.get(keys[9])?.delete(targetFpr);
          if (keys[10] && pendingSessionPrefix) {
            const pSess = sets.get(keys[10]);
            if (pSess) {
              for (const h of pSess) strings.delete(`${pendingSessionPrefix}${h}`);
            }
            sets.delete(keys[10]);
          }
          if (policy.mode === "group" && policy.fixedOwners === null) {
            const all = [...membersMap.values()].map((r) => JSON.parse(r) as Record<string, unknown>);
            const pick = modPickSuccessor(all);
            if (pick) {
              pick.role = "owner";
              membersMap.set(String(pick.fingerprint), JSON.stringify(pick));
            }
          }
          return "kicked";
        }
        if (script.includes("TAG:HASH_DEL_IF_EXPIRED")) {
          const map = getHash(keys[0]);
          const now = Number(argv[0]);
          let removed = 0;
          for (let i = 1; i + 1 < argv.length; i += 2) {
            const field = argv[i];
            const expectedRaw = argv[i + 1];
            const curRaw = map.get(field);
            if (curRaw && curRaw === expectedRaw) {
              let expired = false;
              try {
                const dec = JSON.parse(curRaw) as { expiresAt?: number };
                expired = Number(dec.expiresAt ?? 0) < now;
              } catch {
                expired = true;
              }
              if (expired && map.delete(field)) removed += 1;
            }
          }
          return removed;
        }
        if (script.includes("TAG:PENDING_APPROVE")) {
          const membersMap = getHash(keys[0]);
          const pendingMap = getHash(keys[1]);
          const decisionsMap = getHash(keys[2]);
          const targetFpr = argv[0];
          const maxMembers = Number(argv[1]);
          const now = Number(argv[2]);
          const decisionExpiresAt = Number(argv[3]);
          const actorFpr = argv[5];
          const policy = JSON.parse(argv[6]) as {
            mode: string;
            fixedOwners: string[] | null;
            allowedFprs?: string[] | null;
          };
          const expectedRequestedAt = Number(argv[7]);
          if (policy.mode !== "group" || !modActorAllowed(actorFpr, policy)) return ["forbidden", ""];
          const actorRaw = membersMap.get(actorFpr);
          if (!actorRaw) return ["not_member", ""];
          const actorRole = modEffectiveRole(JSON.parse(actorRaw) as Record<string, unknown>, policy);
          if (actorRole !== "owner" && actorRole !== "admin") return ["forbidden", ""];
          for (const [dfpr, dRaw] of [...decisionsMap.entries()]) {
            try {
              const dec = JSON.parse(dRaw) as { expiresAt?: number };
              if (Number(dec.expiresAt ?? 0) < now) decisionsMap.delete(dfpr);
            } catch {
              decisionsMap.delete(dfpr);
            }
          }
          const raw = pendingMap.get(targetFpr);
          if (!raw) return ["not_found", ""];
          const pending = JSON.parse(raw) as Record<string, unknown>;
          if (Number(pending.expiresAt ?? 0) < now) {
            pendingMap.delete(targetFpr);
            return ["not_found", ""];
          }
          if (expectedRequestedAt >= 0 && Number(pending.requestedAt ?? 0) !== expectedRequestedAt) {
            return ["conflict", ""];
          }
          const existingRaw = membersMap.get(targetFpr);
          let encodedMember = "";
          if (existingRaw) {
            const existing = JSON.parse(existingRaw) as Record<string, unknown>;
            existing.publicKey = pending.publicKey;
            if (pending.bundle !== null && pending.bundle !== undefined) existing.bundle = pending.bundle;
            existing.updatedAt = now;
            existing.gen = (Number(existing.gen) || 1) + 1;
            if (!existing.role) existing.role = "member";
            encodedMember = JSON.stringify(existing);
          } else {
            if (membersMap.size >= maxMembers) return ["room_full", ""];
            encodedMember = JSON.stringify({
              fingerprint: pending.fingerprint,
              publicKey: pending.publicKey,
              bundle: pending.bundle ?? null,
              joinedAt: now,
              updatedAt: now,
              gen: 1,
              role: "member",
            });
          }
          membersMap.set(targetFpr, encodedMember);
          pendingMap.delete(targetFpr);
          decisionsMap.set(
            targetFpr,
            JSON.stringify({
              fingerprint: targetFpr,
              status: "approved",
              reason: "",
              decidedAt: now,
              expiresAt: decisionExpiresAt,
            }),
          );
          return ["approved", encodedMember];
        }
        if (script.includes("TAG:PENDING_REJECT")) {
          const membersMap = getHash(keys[0]);
          const pendingMap = getHash(keys[1]);
          const decisionsMap = getHash(keys[2]);
          const targetFpr = argv[0];
          const reason = argv[1];
          const now = Number(argv[2]);
          const decisionExpiresAt = Number(argv[3]);
          const actorFpr = argv[5];
          const policy = JSON.parse(argv[6]) as {
            mode: string;
            fixedOwners: string[] | null;
            allowedFprs?: string[] | null;
          };
          const expectedRequestedAt = Number(argv[7]);
          if (policy.mode !== "group" || !modActorAllowed(actorFpr, policy)) return "forbidden";
          const actorRaw = membersMap.get(actorFpr);
          if (!actorRaw) return "not_member";
          const actorRole = modEffectiveRole(JSON.parse(actorRaw) as Record<string, unknown>, policy);
          if (actorRole !== "owner" && actorRole !== "admin") return "forbidden";
          for (const [dfpr, dRaw] of [...decisionsMap.entries()]) {
            try {
              const dec = JSON.parse(dRaw) as { expiresAt?: number };
              if (Number(dec.expiresAt ?? 0) < now) decisionsMap.delete(dfpr);
            } catch {
              decisionsMap.delete(dfpr);
            }
          }
          const raw = pendingMap.get(targetFpr);
          if (!raw) return "not_found";
          let pending: { expiresAt?: number; requestedAt?: number };
          try {
            pending = JSON.parse(raw) as { expiresAt?: number; requestedAt?: number };
            if (Number(pending.expiresAt ?? 0) < now) {
              pendingMap.delete(targetFpr);
              return "not_found";
            }
          } catch {
            pendingMap.delete(targetFpr);
            return "not_found";
          }
          if (expectedRequestedAt >= 0 && Number(pending.requestedAt ?? 0) !== expectedRequestedAt) {
            return "conflict";
          }
          pendingMap.delete(targetFpr);
          decisionsMap.set(
            targetFpr,
            JSON.stringify({
              fingerprint: targetFpr,
              status: "rejected",
              reason,
              decidedAt: now,
              expiresAt: decisionExpiresAt,
            }),
          );
          return "rejected";
        }
        if (script.includes("TAG:PENDING_CANCEL")) {
          const pendingTokenKey = keys[0];
          const membersMap = getHash(keys[1]);
          const pendingMap = getHash(keys[2]);
          const decisionsMap = getHash(keys[3]);
          const pendingSessionPrefix = argv[0];
          const now = Number(argv[1]);
          const targetFpr = strings.get(pendingTokenKey);
          if (!targetFpr) return ["bad_token", "", ""];
          const raw = pendingMap.get(targetFpr);
          if (raw) {
            let validPending = false;
            try {
              const pending = JSON.parse(raw) as { expiresAt?: number };
              validPending = Number(pending.expiresAt ?? 0) >= now;
            } catch {
              validPending = false;
            }
            if (validPending) {
              pendingMap.delete(targetFpr);
              decisionsMap.delete(targetFpr);
              const userPendingKey = `${pendingSessionPrefix}u:${targetFpr}`;
              const oldHashes = sets.get(userPendingKey);
              if (oldHashes) {
                for (const h of oldHashes) strings.delete(`${pendingSessionPrefix}${h}`);
              }
              sets.delete(userPendingKey);
              return ["cancelled", targetFpr, ""];
            }
            pendingMap.delete(targetFpr);
          }
          const decRaw = decisionsMap.get(targetFpr);
          if (decRaw) {
            try {
              const dec = JSON.parse(decRaw) as { status?: string; reason?: string; expiresAt?: number };
              if (Number(dec.expiresAt ?? 0) >= now) {
                if (dec.status === "approved") return ["already_approved", targetFpr, ""];
                return ["already_rejected", targetFpr, String(dec.reason ?? "")];
              }
            } catch {
              // 忽略损坏决策
            }
          }
          if (membersMap.has(targetFpr)) return ["already_approved", targetFpr, ""];
          return ["not_found", targetFpr, ""];
        }
        if (script.includes("TAG:MEMBER_UPDATE")) {
          const map = getHash(keys[0]);
          const fpr = argv[0];
          const expectedGen = Number(argv[1]);
          const patch = JSON.parse(argv[2]) as {
            publicKey?: string | null;
            hasBundle?: boolean;
            bundle?: string | null;
            updatedAt: number;
          };
          const existingRaw = map.get(fpr);
          if (!existingRaw) return ["not_found", ""];
          const existing = JSON.parse(existingRaw) as Record<string, unknown>;
          const curGen = Number(existing.gen) || 1;
          if (expectedGen > 0 && curGen !== expectedGen) return ["conflict", existingRaw];
          if (patch.publicKey) existing.publicKey = patch.publicKey;
          if (patch.hasBundle) existing.bundle = patch.bundle ?? null;
          existing.updatedAt = patch.updatedAt;
          existing.gen = curGen + 1;
          const encoded = JSON.stringify(existing);
          map.set(fpr, encoded);
          return ["updated", encoded];
        }
        if (script.includes("TAG:MEMBER_DELETE")) {
          const fpr = argv[0];
          const sessionPrefix = argv[1];
          const promoteSuccessor = argv[2] === "1";
          const pendingSessionPrefix = argv[3];
          const membersMap = hashes.get(keys[0]);
          membersMap?.delete(fpr);
          zsets.get(keys[1])?.delete(fpr);
          zsets.delete(keys[2]);
          hashes.delete(keys[3]);
          zsets.delete(keys[5]);
          hashes.delete(keys[6]);
          hashes.delete(keys[7]);
          const sess = sets.get(keys[4]);
          if (sess) {
            for (const h of sess) strings.delete(`${sessionPrefix}${h}`);
          }
          sets.delete(keys[4]);
          if (keys[8]) hashes.get(keys[8])?.delete(fpr);
          if (keys[9]) hashes.get(keys[9])?.delete(fpr);
          if (keys[10] && pendingSessionPrefix) {
            const pSess = sets.get(keys[10]);
            if (pSess) {
              for (const h of pSess) strings.delete(`${pendingSessionPrefix}${h}`);
            }
            sets.delete(keys[10]);
          }
          if (promoteSuccessor && membersMap && membersMap.size > 0) {
            const all = [...membersMap.values()].map((r) => JSON.parse(r) as Record<string, unknown>);
            const pick = modPickSuccessor(all);
            if (pick) {
              pick.role = "owner";
              membersMap.set(String(pick.fingerprint), JSON.stringify(pick));
            }
          }
          return 1;
        }
        if (script.includes("TAG:SESSION_PUT_IF_MEMBER")) {
          const existingRaw = hashes.get(keys[0])?.get(argv[0]);
          if (!existingRaw) return 0;
          const existing = JSON.parse(existingRaw) as { gen?: number };
          if ((Number(existing.gen) || 1) !== Number(argv[1])) return 0;
          strings.set(keys[1], argv[0]);
          if (!sets.has(keys[2])) sets.set(keys[2], new Set());
          sets.get(keys[2])!.add(argv[2]);
          return 1;
        }
        const parseMetaValue = (
          mval: string | undefined,
        ): { sz: number | null; dedup: string | null; createdAt: number | null } => {
          if (!mval) return { sz: null, dedup: null, createdAt: null };
          const sep1 = mval.indexOf("|");
          if (sep1 < 0) return { sz: null, dedup: null, createdAt: null };
          const sz = Number(mval.slice(0, sep1));
          const rest = mval.slice(sep1 + 1);
          const sep2 = rest.indexOf("|");
          if (sep2 >= 0) {
            const maybeCreated = Number(rest.slice(0, sep2));
            if (Number.isFinite(maybeCreated) && rest.slice(0, sep2) !== "") {
              return { sz: Number.isFinite(sz) ? sz : null, dedup: rest.slice(sep2 + 1), createdAt: maybeCreated };
            }
          }
          return { sz: Number.isFinite(sz) ? sz : null, dedup: rest, createdAt: null };
        };
        const ensureRowIndexed = (
          lid: string,
          ord: Map<string, number>,
          data: Map<string, string>,
          exp: Map<string, number>,
          dedup: Map<string, string>,
          meta: Map<string, string>,
          now: number | null,
          curBytes: number,
        ): { lexp: number | null; curBytes: number; ok: boolean } => {
          const existingExp = exp.get(lid);
          if (existingExp !== undefined) {
            return { lexp: existingExp, curBytes, ok: true };
          }
          const lraw = data.get(lid);
          if (!lraw) {
            ord.delete(lid);
            meta.delete(lid);
            return { lexp: null, curBytes, ok: false };
          }
          try {
            const parsed = JSON.parse(lraw) as {
              expiresAt?: number;
              from?: string;
              msg_id?: string;
              created_at?: number;
            };
            const lexp = Number(parsed.expiresAt ?? 0) || 0;
            if (now !== null && lexp < now) {
              ord.delete(lid);
              data.delete(lid);
              meta.delete(lid);
              return { lexp: null, curBytes, ok: false };
            }
            const lsz = Buffer.byteLength(lraw, "utf8");
            const lcreated = Number(parsed.created_at ?? 0) || 0;
            const ldedup = `${parsed.from ?? ""}:${parsed.msg_id ?? ""}`;
            exp.set(lid, lexp);
            if (ldedup !== ":") dedup.set(ldedup, lid);
            if (!meta.has(lid)) curBytes += lsz;
            meta.set(lid, `${lsz}|${lcreated}|${ldedup}`);
            return { lexp, curBytes, ok: true };
          } catch {
            ord.delete(lid);
            data.delete(lid);
            meta.delete(lid);
            return { lexp: null, curBytes, ok: false };
          }
        };
        const migrateV1IfNeeded = (
          ord: Map<string, number>,
          data: Map<string, string>,
          exp: Map<string, number>,
          dedup: Map<string, string>,
          meta: Map<string, string>,
          now: number | null,
        ): number => {
          if (ord.size === 0) {
            ord.clear();
            exp.clear();
            data.clear();
            dedup.clear();
            meta.clear();
            return 0;
          }
          const isV2 = meta.get("__v") === "2";
          let curBytes = Number(meta.get("__bytes") ?? "0") || 0;
          const ordSorted = [...ord.entries()].sort((a, b) => a[1] - b[1]).map(([id]) => id);
          const expSorted = [...exp.entries()].sort((a, b) => a[1] - b[1]).map(([id]) => id);
          if (
            isV2 &&
            ord.size === exp.size &&
            ord.size === data.size &&
            meta.size === ord.size + 2 &&
            ordSorted.length > 0 &&
            expSorted.length > 0 &&
            exp.has(ordSorted[0]) &&
            exp.has(ordSorted[ordSorted.length - 1]) &&
            ord.has(expSorted[0]) &&
            ord.has(expSorted[expSorted.length - 1])
          ) {
            return curBytes;
          }
          for (const eid of [...exp.keys()]) {
            if (!ord.has(eid) || !data.has(eid)) {
              curBytes = removeQueueId(eid, ord, data, exp, dedup, meta, curBytes);
            }
          }
          for (const dk of [...data.keys()]) {
            if (!ord.has(dk)) data.delete(dk);
          }
          for (const mk of [...meta.keys()]) {
            if (mk !== "__bytes" && mk !== "__v" && !ord.has(mk)) {
              const { dedup: ededup } = parseMetaValue(meta.get(mk));
              if (ededup && dedup.get(ededup) === mk) dedup.delete(ededup);
              meta.delete(mk);
            }
          }
          for (const [df, targetId] of [...dedup.entries()]) {
            if (!targetId || !ord.has(targetId)) {
              dedup.delete(df);
            }
          }
          curBytes = 0;
          for (const lid of [...ord.keys()]) {
            exp.delete(lid);
            meta.delete(lid);
            const r = ensureRowIndexed(lid, ord, data, exp, dedup, meta, now, curBytes);
            curBytes = r.curBytes;
          }
          if (ord.size > 0) {
            meta.set("__bytes", String(curBytes));
            meta.set("__v", "2");
          } else {
            ord.clear();
            exp.clear();
            data.clear();
            dedup.clear();
            meta.clear();
            curBytes = 0;
          }
          return curBytes;
        };
        const removeQueueId = (
          eid: string,
          ord: Map<string, number>,
          data: Map<string, string>,
          exp: Map<string, number>,
          dedup: Map<string, string>,
          meta: Map<string, string>,
          curBytes: number,
        ): number => {
          ord.delete(eid);
          exp.delete(eid);
          data.delete(eid);
          const mval = meta.get(eid);
          if (mval) {
            const { sz: esz, dedup: ededup } = parseMetaValue(mval);
            curBytes = Math.max(0, curBytes - (esz ?? 0));
            if (ededup && dedup.get(ededup) === eid) dedup.delete(ededup);
            meta.delete(eid);
          }
          return curBytes;
        };
        const pruneExpired = (
          ord: Map<string, number>,
          data: Map<string, string>,
          exp: Map<string, number>,
          dedup: Map<string, string>,
          meta: Map<string, string>,
          now: number,
          limit: number,
        ): { curBytes: number; removed: number } => {
          let curBytes = Number(meta.get("__bytes") ?? "0") || 0;
          const expired = [...exp.entries()]
            .filter(([, score]) => score < now)
            .sort((a, b) => a[1] - b[1])
            .slice(0, limit);
          for (const [eid] of expired) {
            curBytes = removeQueueId(eid, ord, data, exp, dedup, meta, curBytes);
          }
          meta.set("__bytes", String(curBytes));
          return { curBytes, removed: expired.length };
        };
        if (script.includes("TAG:QUEUE_PUSH")) {
          const ord = getZset(keys[0]);
          const data = getHash(keys[1]);
          const seqKey = keys[2];
          const exp = getZset(keys[3]);
          const dedup = getHash(keys[4]);
          const meta = getHash(keys[5]);

          const payloadRaw = argv[0];
          const dedupField = argv[1];
          const maxQueue = Number(argv[2]);
          const now = Number(argv[3]);
          const expiresAt = Number(argv[5]);
          const byteSize = Number(argv[6]);
          const maxQueueBytes = Number(argv[7]);
          const createdAt = Number(argv[8] ?? 0) || 0;

          migrateV1IfNeeded(ord, data, exp, dedup, meta, now);
          let curBytes = Number(meta.get("__bytes") ?? "0") || 0;
          for (let round = 0; round < 64; round++) {
            const pruned = pruneExpired(ord, data, exp, dedup, meta, now, 128);
            curBytes = pruned.curBytes;
            if (pruned.removed < 128) break;
            if (ord.size < maxQueue && curBytes + byteSize <= maxQueueBytes) break;
          }

          const existingId = dedup.get(dedupField);
          if (existingId) {
            const existingExp = exp.get(existingId) ?? 0;
            if (existingExp >= now && data.has(existingId)) {
              return ["dup", existingId];
            }
            dedup.delete(dedupField);
          }

          if (ord.size >= maxQueue || curBytes + byteSize > maxQueueBytes) {
            return ["full", ""];
          }

          const seq = (counters.get(seqKey) ?? 0) + 1;
          counters.set(seqKey, seq);
          const id = String(seq);
          curBytes += byteSize;
          ord.set(id, seq);
          exp.set(id, expiresAt);
          data.set(id, payloadRaw);
          dedup.set(dedupField, id);
          meta.set(id, `${byteSize}|${createdAt}|${dedupField}`);
          meta.set("__bytes", String(curBytes));
          meta.set("__v", "2");
          return ["ok", id];
        }
        if (script.includes("TAG:QUEUE_PEEK")) {
          if (opts?.stats) opts.stats.peekEvalCalls += 1;
          const ord = getZset(keys[0]);
          const data = getHash(keys[1]);
          const exp = getZset(keys[2]);
          const dedup = getHash(keys[3]);
          const meta = getHash(keys[4]);
          const now = Number(argv[0]);
          const maxBytes = Number(argv[1]);
          const tombstoneOversized = argv[2] === "1";

          let curBytes = migrateV1IfNeeded(ord, data, exp, dedup, meta, now);
          if (ord.size === 0) return ["0", []];
          curBytes = pruneExpired(ord, data, exp, dedup, meta, now, 128).curBytes;
          if (maxBytes <= 0) {
            const validRem = [...exp.values()].filter((s) => s >= now).length;
            return [validRem > 0 ? "1" : "0", []];
          }
          const out: string[] = [];
          let usedBytes = 0;
          let hasMore = "0";
          let included = 0;
          let offset = 0;
          for (let round = 0; round < 100; round++) {
            const ids = zrangeAsc(keys[0]).slice(offset, offset + 64);
            if (ids.length === 0) break;
            let hitLimit = false;
            for (const id of ids) {
              const idxRes = ensureRowIndexed(id, ord, data, exp, dedup, meta, now, curBytes);
              curBytes = idxRes.curBytes;
              if (!idxRes.ok || idxRes.lexp === null || idxRes.lexp < now) {
                curBytes = removeQueueId(id, ord, data, exp, dedup, meta, curBytes);
                continue;
              }
              const { sz: msz, dedup: mdedup, createdAt: mcreated } = parseMetaValue(meta.get(id));
              const estWireSz = msz !== null ? Math.max(0, msz + id.length - 16) : null;
              if (estWireSz !== null && usedBytes + estWireSz > maxBytes) {
                if (included === 0 && tombstoneOversized) {
                  let tFrom = "";
                  let tMsgId = "";
                  if (mdedup) {
                    const col = mdedup.indexOf(":");
                    if (col >= 0) {
                      tFrom = mdedup.slice(0, col);
                      tMsgId = mdedup.slice(col + 1);
                    }
                  }
                  if (tFrom && tMsgId) {
                    out.push(
                      id,
                      JSON.stringify({
                        from: tFrom,
                        msg_id: tMsgId,
                        blocks: [],
                        created_at: mcreated ?? 0,
                        expiresAt: idxRes.lexp,
                        oversized: true,
                        byte_size: msz,
                      }),
                    );
                    included = 1;
                    offset += 1;
                    hitLimit = true;
                    break;
                  }
                } else {
                  hasMore = "1";
                  hitLimit = true;
                  break;
                }
              }
              if (opts?.stats) opts.stats.peekDataBodyReads += 1;
              const raw = data.get(id);
              if (!raw) {
                curBytes = removeQueueId(id, ord, data, exp, dedup, meta, curBytes);
                continue;
              }
              const sz = Math.max(0, Buffer.byteLength(raw, "utf8") + id.length - 16);
              if (usedBytes + sz > maxBytes) {
                if (included === 0 && tombstoneOversized) {
                  if (opts?.stats) opts.stats.peekJsonDecodes += 1;
                  const parsed = JSON.parse(raw) as { from?: string; msg_id?: string; created_at?: number };
                  out.push(
                    id,
                    JSON.stringify({
                      from: parsed.from ?? "",
                      msg_id: parsed.msg_id ?? "",
                      blocks: [],
                      created_at: parsed.created_at ?? 0,
                      expiresAt: idxRes.lexp,
                      oversized: true,
                      byte_size: Buffer.byteLength(raw, "utf8"),
                    }),
                  );
                  included = 1;
                  offset += 1;
                } else {
                  hasMore = "1";
                }
                hitLimit = true;
                break;
              }
              out.push(id, raw);
              usedBytes += sz;
              included += 1;
              offset += 1;
              if (included >= 128) {
                hitLimit = true;
                break;
              }
            }
            if (hitLimit) break;
          }
          meta.set("__bytes", String(curBytes));
          if (hasMore === "0") {
            const validTotal = [...exp.values()].filter((s) => s >= now).length;
            if (validTotal > included) hasMore = "1";
          }
          return [hasMore, out];
        }
        if (script.includes("TAG:QUEUE_COUNT")) {
          const ord = getZset(keys[0]);
          const data = getHash(keys[1]);
          const exp = getZset(keys[2]);
          const dedup = getHash(keys[3]);
          const meta = getHash(keys[4]);
          const now = Number(argv[0]);
          migrateV1IfNeeded(ord, data, exp, dedup, meta, now);
          for (let round = 0; round < 64; round++) {
            const pruned = pruneExpired(ord, data, exp, dedup, meta, now, 128);
            if (pruned.removed < 128) break;
          }
          return [...exp.values()].filter((s) => s >= now).length;
        }
        if (script.includes("TAG:QUEUE_ACK")) {
          const ord = getZset(keys[0]);
          const data = getHash(keys[1]);
          const exp = getZset(keys[2]);
          const dedup = getHash(keys[3]);
          const meta = getHash(keys[4]);
          migrateV1IfNeeded(ord, data, exp, dedup, meta, null);
          let curBytes = Number(meta.get("__bytes") ?? "0") || 0;
          let removed = 0;
          for (const id of argv) {
            if (ord.has(id)) removed += 1;
            curBytes = removeQueueId(id, ord, data, exp, dedup, meta, curBytes);
          }
          meta.set("__bytes", String(curBytes));
          return removed;
        }
        throw new Error(`Unknown Lua script: ${script}`);
      }
      default:
        throw new Error(`Unsupported mock Redis cmd: ${op}`);
    }
  };

  return (async (_input, init) => {
    const args = JSON.parse(String(init?.body ?? "[]")) as Array<string | number>;
    const result = exec(args);
    return new Response(JSON.stringify({ result }), {
      status: 200,
      headers: { "Content-Type": "application/json" },
    });
  }) as typeof fetch;
}

describe("Vercel Serverless Room Handler + UpstashRedisStore", () => {
  let alice: User;
  let bob: User;
  let charlie: User;

  beforeAll(async () => {
    [alice, bob, charlie] = await Promise.all([makeUser("alice"), makeUser("bob"), makeUser("charlie")]);
  });

  it("handles full HTTP lifecycle with UpstashRedisStore and Vercel rewrite query routing", async () => {
    const redisStore = new UpstashRedisStore({
      restUrl: "https://mock-upstash.example.com",
      restToken: "tok",
      keyPrefix: "pigeon:test:",
      fetchImpl: createMockUpstashFetch(),
    });
    const handler = createVercelRoomHandler({
      env: {
        ROOM_MODE: "dm",
        ROOM_NAME: "Vercel 私聊",
        ROOM_SECRET: "vc-pass-77",
      },
      store: redisStore,
    });

    // CORS preflight
    const pre = await handler(new Request("https://room.vercel.app/api/join", { method: "OPTIONS" }));
    expect(pre.status).toBe(204);
    expect(pre.headers.get("Access-Control-Allow-Origin")).toBe("*");

    // Health via rewrite (?r=health)
    const hRes = await handler(new Request("https://room.vercel.app/api/room?r=health", { method: "GET" }));
    expect(hRes.status).toBe(200);
    const health = await hRes.json();
    expect(health).toMatchObject({
      ok: true,
      kind: "pigeon-room",
      protocol: 2,
      mode: "dm",
      room_name: "Vercel 私聊",
      requires_secret: true,
      transport: ["http"],
    });

    const post = (route: string, body: unknown, token?: string) =>
      handler(
        new Request(`https://room.vercel.app/api/${route}`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            ...(token ? { Authorization: `Bearer ${token}` } : {}),
          },
          body: JSON.stringify(body),
        }),
      );

    // Alice joins
    const c1 = (await (await post("challenge", {})).json()) as { nonce: string };
    const j1Res = await post("join", {
      fingerprint: alice.fpr,
      public_key: alice.pub,
      bundle: '{"v":2,"u":"alice"}',
      sig_b64: await sign(alice, "pigeon-room-join", c1.nonce),
      nonce: c1.nonce,
      secret: "vc-pass-77",
    });
    expect(j1Res.status).toBe(200);
    const j1 = (await j1Res.json()) as { token: string; room: { members: unknown[] } };
    expect(j1.room.members).toHaveLength(1);

    // Bob joins
    const c2 = (await (await post("challenge", {})).json()) as { nonce: string };
    const j2Res = await post("join", {
      fingerprint: bob.fpr,
      public_key: bob.pub,
      bundle: '{"v":2,"u":"bob"}',
      sig_b64: await sign(bob, "pigeon-room-join", c2.nonce),
      nonce: c2.nonce,
      secret: "vc-pass-77",
    });
    expect(j2Res.status).toBe(200);
    const j2 = (await j2Res.json()) as { token: string; room: { members: unknown[] } };
    expect(j2.room.members).toHaveLength(2);

    // Charlie blocked by DM 2-member lock
    const c3 = (await (await post("challenge", {})).json()) as { nonce: string };
    const j3Res = await post("join", {
      fingerprint: charlie.fpr,
      public_key: charlie.pub,
      sig_b64: await sign(charlie, "pigeon-room-join", c3.nonce),
      nonce: c3.nonce,
      secret: "vc-pass-77",
    });
    expect(j3Res.status).toBe(403);
    expect((await j3Res.json()).error.code).toBe("room_full");

    // Alice sends encrypted blocks -> Bob syncs and receives them
    const sRes = await post("send", { msg_id: "VC01", blocks: ["BLK-A"] }, j1.token);
    expect(sRes.status).toBe(200);
    expect((await sRes.json()).queued).toBe(1);

    const syncRes = await post("sync", {}, j2.token);
    expect(syncRes.status).toBe(200);
    const syncData = await syncRes.json();
    expect(syncData.messages).toHaveLength(1);
    expect(syncData.messages[0].msg_id).toBe("VC01");
    expect(syncData.messages[0].queue_id).toBeTruthy();
    expect(syncData.room.members).toHaveLength(2);

    // 未 ACK 前仍在队列中（P0-5）
    const syncBeforeAck = await post("sync", {}, j2.token);
    expect((await syncBeforeAck.json()).messages).toHaveLength(1);

    // 显式 POST /api/ack 后队列清空
    const ackRes = await post("ack", { queue_ids: [syncData.messages[0].queue_id] }, j2.token);
    expect(ackRes.status).toBe(200);
    expect((await ackRes.json()).acked).toBe(1);

    const syncRes2 = await post("sync", {}, j2.token);
    expect((await syncRes2.json()).messages).toHaveLength(0);

    // Leave revokes token
    const leaveRes = await post("leave", {}, j1.token);
    expect(leaveRes.status).toBe(200);
    const sendAfterLeave = await post("send", { msg_id: "VC02", blocks: ["NO"] }, j1.token);
    expect(sendAfterLeave.status).toBe(401);
  });

  it("P1-4: expired entries in Redis queue are pruned before capacity check", async () => {
    const store = new UpstashRedisStore({
      restUrl: "https://mock-upstash.example.com",
      restToken: "tok",
      keyPrefix: "pigeon:test:exp:",
      fetchImpl: createMockUpstashFetch(),
    });
    const t0 = 1_700_000_000_000;
    // 填满 2 条（maxQueue=2）
    expect((await store.queuePush({ toFpr: bob.fpr, fromFpr: alice.fpr, msgId: "M1", blocks: ["a"], createdAt: t0, expiresAt: t0 + 1000 }, 2, t0)).ok).toBe(true);
    expect((await store.queuePush({ toFpr: bob.fpr, fromFpr: alice.fpr, msgId: "M2", blocks: ["b"], createdAt: t0, expiresAt: t0 + 1000 }, 2, t0)).ok).toBe(true);
    expect((await store.queuePush({ toFpr: bob.fpr, fromFpr: alice.fpr, msgId: "M3", blocks: ["c"], createdAt: t0, expiresAt: t0 + 5000 }, 2, t0)).ok).toBe(false);
    // 过期后立刻腾出容量，不再被过期项永久卡死
    const t1 = t0 + 2000;
    expect((await store.queuePush({ toFpr: bob.fpr, fromFpr: alice.fpr, msgId: "M3", blocks: ["c"], createdAt: t1, expiresAt: t1 + 5000 }, 2, t1)).ok).toBe(true);
    expect(await store.queueCount(bob.fpr, t1)).toBe(1);
  });

  it("P1-16: isolates Preview vs Production Redis keyspace, blocks ALLOW_MEMORY_STORE in production, reports storage_ready", async () => {
    const prodPrefix = resolveRedisKeyPrefix({ VERCEL_ENV: "production", VERCEL_PROJECT_ID: "prj_123" });
    const prevPrefix = resolveRedisKeyPrefix({
      VERCEL_ENV: "preview",
      VERCEL_PROJECT_ID: "prj_123",
      VERCEL_GIT_COMMIT_REF: "feat-ui",
    });
    expect(prodPrefix).not.toBe(prevPrefix);
    expect(prodPrefix).toBe("pigeon:production:prj_123:");
    expect(prevPrefix).toBe("pigeon:preview:prj_123:feat-ui:");

    // 空/纯冒号前缀被拒
    expect(() => resolveRedisKeyPrefix({ REDIS_KEY_PREFIX: ":::" })).toThrow();

    // 生产环境禁止 ALLOW_MEMORY_STORE=1
    const prodMemHandler = createVercelRoomHandler({
      env: { ROOM_MODE: "group", ROOM_SECRET: "prod-sec", VERCEL_ENV: "production", ALLOW_MEMORY_STORE: "1" },
    });
    const healthRes = await prodMemHandler(new Request("https://room.vercel.app/health", { method: "GET" }));
    expect(healthRes.status).toBe(200);
    expect((await healthRes.json()).storage_ready).toBe(false);
    const chRes = await prodMemHandler(new Request("https://room.vercel.app/api/challenge", { method: "POST" }));
    expect(chRes.status).toBe(503);
    expect((await chRes.json()).error.code).toBe("storage_not_configured");
  });

  it("returns 503 storage_not_configured if Redis env vars are missing", async () => {
    const handler = createVercelRoomHandler({ env: { ROOM_MODE: "group", ROOM_SECRET: "vc-sec" } });
    const res = await handler(new Request("https://room.vercel.app/api/challenge", { method: "POST" }));
    expect(res.status).toBe(503);
    expect((await res.json()).error.code).toBe("storage_not_configured");
  });

  it("NEW-P1-03: 升级兼容旧版 v1 Redis 队列回填，且 >128 条过期积压绝不被返回或触发误报 queue_full", async () => {
    const t0 = 1_700_000_000_000;
    const prefix = "pigeon:test:v1mig:";
    const mockFetch = createMockUpstashFetch({
      seed: ({ zsets, hashes, counters }) => {
        // 构造纯旧版 v1 队列：仅有 queue_ord 与 queue_data，无 queue_exp / queue_dedup / queue_meta
        const ord = new Map<string, number>();
        const data = new Map<string, string>();
        // 1 条已过期旧消息
        ord.set("1", 1);
        data.set(
          "1",
          JSON.stringify({ from: alice.fpr, msg_id: "OLD_EXP", blocks: ["expired"], created_at: t0 - 5000, expiresAt: t0 - 10 }),
        );
        // 1 条未过期大体积旧消息（10KB）
        ord.set("2", 2);
        data.set(
          "2",
          JSON.stringify({ from: alice.fpr, msg_id: "OLD_LIVE", blocks: ["L".repeat(10_000)], created_at: t0 - 100, expiresAt: t0 + 60_000 }),
        );
        zsets.set(`${prefix}queue_ord:${bob.fpr}`, ord);
        hashes.set(`${prefix}queue_data:${bob.fpr}`, data);
        counters.set(`${prefix}queue_seq`, 2);
      },
    });

    const store = new UpstashRedisStore({
      restUrl: "https://mock-upstash.example.com",
      restToken: "tok",
      keyPrefix: prefix,
      fetchImpl: mockFetch,
    });

    // 1. 重发旧消息 OLD_LIVE 必须触发去重，且旧消息 10KB 必须计入总字节配额（12KB 上限应拒绝新 5KB 消息）
    const dupRes = await store.queuePush(
      { toFpr: bob.fpr, fromFpr: alice.fpr, msgId: "OLD_LIVE", blocks: ["L".repeat(10_000)], createdAt: t0, expiresAt: t0 + 60_000 },
      50,
      t0,
      12_000,
    );
    expect(dupRes).toMatchObject({ ok: true, id: "2", duplicate: true });

    const quotaRejected = await store.queuePush(
      { toFpr: bob.fpr, fromFpr: alice.fpr, msgId: "TOO_BIG", blocks: ["N".repeat(5_000)], createdAt: t0, expiresAt: t0 + 60_000 },
      50,
      t0,
      12_000,
    );
    expect(quotaRejected.ok).toBe(false);

    // 2. Peek 绝不返回已过期的 OLD_EXP，只返回 OLD_LIVE
    const peekedV1 = await store.queuePeek(bob.fpr, 1_000_000, t0);
    expect(peekedV1.messages.map((m) => m.msg_id)).toEqual(["OLD_LIVE"]);

    // 3. 压入 160 条短 TTL 过期项 + 2 条长 TTL 有效项，时间推进后 peek 绝不返回任何过期项，且不误报 full
    const storeMany = new UpstashRedisStore({
      restUrl: "https://mock-upstash.example.com",
      restToken: "tok",
      keyPrefix: "pigeon:test:exp160:",
      fetchImpl: createMockUpstashFetch(),
    });
    for (let i = 0; i < 160; i++) {
      const r = await storeMany.queuePush(
        { toFpr: bob.fpr, fromFpr: alice.fpr, msgId: `SHORT_${i}`, blocks: ["x"], createdAt: t0 + i, expiresAt: t0 + 1000 },
        162,
        t0,
      );
      expect(r.ok).toBe(true);
    }
    for (let i = 0; i < 2; i++) {
      const r = await storeMany.queuePush(
        { toFpr: bob.fpr, fromFpr: alice.fpr, msgId: `KEEP_${i}`, blocks: ["ok"], createdAt: t0 + 200 + i, expiresAt: t0 + 90_000 },
        162,
        t0,
      );
      expect(r.ok).toBe(true);
    }
    const tLater = t0 + 5000;
    const peekedAfter = await storeMany.queuePeek(bob.fpr, 1_000_000, tLater);
    expect(peekedAfter.messages.map((m) => m.msg_id)).toEqual(["KEEP_0", "KEEP_1"]);
    expect(peekedAfter.hasMore).toBe(false);
    // 推送新消息也必须能清掉全部 160 条过期项而不误报 full
    const pushedNew = await storeMany.queuePush(
      { toFpr: bob.fpr, fromFpr: alice.fpr, msgId: "AFTER_EXP", blocks: ["fresh"], createdAt: tLater, expiresAt: tLater + 90_000 },
      162,
      tLater,
    );
    expect(pushedNew.ok).toBe(true);
    expect(await storeMany.queueCount(bob.fpr, tLater)).toBe(3);
  });

  it("NEW2-P0-02: 滚动升级新旧写端交叠时，旧端后写入的无索引有效消息绝不被误删或漏计，且超大首行支持墓碑出队", async () => {
    const t0 = 1_700_000_000_000;
    const prefix = "pigeon:test:overlap:";
    let capturedState: {
      zsets: Map<string, Map<string, number>>;
      hashes: Map<string, Map<string, string>>;
    } | null = null;
    const mockFetch = createMockUpstashFetch({
      seed: ({ zsets, hashes }) => {
        capturedState = { zsets, hashes };
      },
    });
    const store = new UpstashRedisStore({
      restUrl: "https://mock-upstash.example.com",
      restToken: "tok",
      keyPrefix: prefix,
      fetchImpl: mockFetch,
    });

    // 1. 新端先访问空队列（复现 NEW2-P0-02 首步）
    expect(await store.queueCount(bob.fpr, t0)).toBe(0);

    // 2. 模拟滚动升级中的旧 v1 实例写入一条 1 小时有效的新消息（只写 queue_ord 和 queue_data，不写 queue_exp/meta）
    const ordKey = `${prefix}queue_ord:${bob.fpr}`;
    const dataKey = `${prefix}queue_data:${bob.fpr}`;
    if (!capturedState!.zsets.has(ordKey)) capturedState!.zsets.set(ordKey, new Map());
    if (!capturedState!.hashes.has(dataKey)) capturedState!.hashes.set(dataKey, new Map());
    capturedState!.zsets.get(ordKey)!.set("527", 527);
    capturedState!.hashes.get(dataKey)!.set(
      "527",
      JSON.stringify({
        from: alice.fpr,
        msg_id: "V1_OVERLAP_MSG",
        blocks: ["overlap-block"],
        created_at: t0,
        expiresAt: t0 + 3_600_000,
      }),
    );

    // 3. 新端 count 与 peek 必须即时补齐索引并完整保留消息（绝不视为 0 或删除！）
    expect(await store.queueCount(bob.fpr, t0 + 10)).toBe(1);
    const peeked = await store.queuePeek(bob.fpr, 1_000_000, t0 + 10);
    expect(peeked.messages.map((m) => m.msg_id)).toEqual(["V1_OVERLAP_MSG"]);
    expect(capturedState!.zsets.get(ordKey)!.size).toBe(1);

    // 4. 在已有 v2 队列 (__v='2') 上旧端再混写一条消息，也必须被增量校准识别
    capturedState!.zsets.get(ordKey)!.set("528", 528);
    capturedState!.hashes.get(dataKey)!.set(
      "528",
      JSON.stringify({
        from: alice.fpr,
        msg_id: "V1_OVERLAP_MSG_2",
        blocks: ["B".repeat(12_000)],
        created_at: t0 + 20,
        expiresAt: t0 + 3_600_000,
      }),
    );
    expect(await store.queueCount(bob.fpr, t0 + 30)).toBe(2);
    const peeked2 = await store.queuePeek(bob.fpr, 1_000_000, t0 + 30);
    expect(peeked2.messages.map((m) => m.msg_id)).toEqual(["V1_OVERLAP_MSG", "V1_OVERLAP_MSG_2"]);

    // 5. P1-20: 超大首行在 tombstoneOversized=false 返回空+hasMore，true 返回紧凑墓碑
    await store.queueAck(bob.fpr, ["527"]);
    const smallNoTomb = await store.queuePeek(bob.fpr, 5_000, t0 + 40, { tombstoneOversized: false });
    expect(smallNoTomb.messages).toHaveLength(0);
    expect(smallNoTomb.hasMore).toBe(true);
    const smallTomb = await store.queuePeek(bob.fpr, 5_000, t0 + 40, { tombstoneOversized: true });
    expect(smallTomb.messages).toHaveLength(1);
    expect(smallTomb.messages[0].oversized).toBe(true);
    expect(smallTomb.messages[0].blocks).toEqual([]);
    // 6. NEW2-P0-02 等基数漂移场景：v2 写 id=530 -> 旧 v1 实例 ACK 掉 530（仅删 ord/data 不删 exp/meta）并压入 531（仅写 ord/data 不写 exp/meta）
    // 此时 ZCARD(ordKey) == ZCARD(expKey)，reconcileQueue 必须通过尾元素与元信息校验识别漂移、清理 530 并完整保留 531！
    await store.queueAck(bob.fpr, ["528"]);
    const pushedV2 = await store.queuePush(
      { toFpr: bob.fpr, fromFpr: alice.fpr, msgId: "V2_SEED_530", blocks: ["v2-payload"], createdAt: t0 + 50, expiresAt: t0 + 3_600_000 },
      50,
      t0 + 50,
    );
    expect(pushedV2.ok).toBe(true);
    const v2Id = pushedV2.id!;
    // 模拟旧 v1 ACK 删掉 v2Id，仅操作 ordKey 与 dataKey，残留 expKey/metaKey/dedupKey
    capturedState!.zsets.get(ordKey)!.delete(v2Id);
    capturedState!.hashes.get(dataKey)!.delete(v2Id);
    // 紧接着旧 v1 push 一条新消息 599，只写 ordKey/dataKey -> 此时 ord.size === exp.size === 1
    capturedState!.zsets.get(ordKey)!.set("599", 599);
    capturedState!.hashes.get(dataKey)!.set(
      "599",
      JSON.stringify({
        from: alice.fpr,
        msg_id: "V1_SAME_CARD_MSG",
        blocks: ["same-card-payload"],
        created_at: t0 + 60,
        expiresAt: t0 + 3_600_000,
      }),
    );
    expect(await store.queueCount(bob.fpr, t0 + 70)).toBe(1);
    const peekSameCard = await store.queuePeek(bob.fpr, 1_000_000, t0 + 70);
    expect(peekSameCard.messages.map((m) => m.msg_id)).toEqual(["V1_SAME_CARD_MSG"]);
    expect(capturedState!.zsets.get(`${prefix}queue_exp:${bob.fpr}`)!.has(v2Id)).toBe(false);
    expect(capturedState!.zsets.get(`${prefix}queue_exp:${bob.fpr}`)!.has("599")).toBe(true);

    // 7. NEW-P1-03: 强制校准同步清理指向不存在 ID 的孤立 dedupKey 映射
    const dedupKey = `${prefix}queue_dedup:${bob.fpr}`;
    capturedState!.hashes.get(dedupKey)!.set(`${alice.fpr}:GHOST_900`, "900");
    // 制造一处基数漂移触发强制校准
    capturedState!.hashes.get(dataKey)!.set("901", '{"orphan":true}');
    expect(await store.queueCount(bob.fpr, t0 + 80)).toBe(1);
    expect(capturedState!.hashes.get(dedupKey)!.has(`${alice.fpr}:GHOST_900`)).toBe(false);
  });

  it("health works even without Redis env vars configured yet", async () => {
    const handler = createVercelRoomHandler({
      env: { ROOM_MODE: "group", ROOM_NAME: "预检群", ROOM_SECRET: "precheck-sec" },
      store: new MemoryRoomStore(),
    });
    const res = await handler(new Request("https://room.vercel.app/health", { method: "GET" }));
    expect(res.status).toBe(200);
    expect((await res.json()).room_name).toBe("预检群");
  });

  it("NEW5-P0-02: UpstashRedisStore 在 1,499,969/1,499,970/1,499,990/1,500,000 B 精确上限原样交付，1,500,001 B 才墓碑化", async () => {
    const enc = new TextEncoder();
    const fixedNow = 1_797_400_000_000;
    const targets = [1_499_969, 1_499_970, 1_499_990, 1_500_000, 1_500_001];

    for (const targetBytes of targets) {
      const store = new UpstashRedisStore({
        restUrl: "https://redis.edge.local",
        restToken: "edge-token",
        keyPrefix: `edge_${targetBytes}:`,
        fetchImpl: createMockUpstashFetch(),
      });
      const engine = new RoomEngine({
        config: parseRoomConfig({
          ROOM_MODE: "group",
          ROOM_NAME: "密鸽房间",
          MAX_MEMBERS: "2",
          ROOM_SECRET: "rd-edge",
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
          sig_b64: await sign(u, "pigeon-room-join", ch.nonce),
          nonce: ch.nonce,
          secret: "rd-edge",
        });
      }
      const baseBlocks = [...Array.from({ length: 93 }, () => "R".repeat(16_000)), ""];
      const probe = await store.queuePush(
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
      const nextIdStr = String(Number(probe.id!) + 1);
      await store.queueAck(bob.fpr, [probe.id!]);
      const basePageBytes = enc.encode(
        JSON.stringify({
          room: { mode: "group", name: "密鸽房间", max_members: 2, members: [] },
          online: [],
          messages: [{ queue_id: nextIdStr, from: alice.fpr, msg_id: "edge", blocks: baseBlocks, created_at: fixedNow }],
          has_more: false,
          bundle_hash: null,
          members_omitted: true,
          online_omitted: true,
          members_total: 2,
        }),
      ).byteLength;

      const tailLen = targetBytes - basePageBytes;
      const exactBlocks = [...Array.from({ length: 93 }, () => "R".repeat(16_000)), "X".repeat(tailLen)];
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
      expect(pushed.id).toBe(nextIdStr);

      const page = await engine.sync(bob.fpr, { omitMembers: true });
      const actualBytes = enc.encode(JSON.stringify(page)).byteLength;
      expect(actualBytes).toBeLessThanOrEqual(1_500_000);
      expect(page.messages).toHaveLength(1);
      if (targetBytes <= 1_500_000) {
        expect(actualBytes).toBe(targetBytes);
        expect(page.messages[0].oversized).toBeUndefined();
        expect(page.messages[0].blocks).toEqual(exactBlocks);
      } else {
        expect(page.messages[0].oversized).toBe(true);
        expect(page.messages[0].blocks).toEqual([]);
      }
    }
  });

  it("NEW6-P1-01: 1,536,000 B 远超限遗留行在 Redis 65,536 / 1,499,999 / 1,500,000 B 同步全程零 dataKey 正文读取、零 JSON 解码且至多 2 次 peek", async () => {
    const fixedNow = 1_797_400_000_000;
    const stats = { peekEvalCalls: 0, peekDataBodyReads: 0, peekJsonDecodes: 0 };
    const store = new UpstashRedisStore({
      restUrl: "https://redis.huge.local",
      restToken: "huge-token",
      keyPrefix: "huge_1536k:",
      fetchImpl: createMockUpstashFetch({ stats }),
    });
    const engine = new RoomEngine({
      config: parseRoomConfig({
        ROOM_MODE: "group",
        ROOM_NAME: "密鸽房间",
        MAX_MEMBERS: "2",
        ROOM_SECRET: "rd-huge",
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
        sig_b64: await sign(u, "pigeon-room-join", ch.nonce),
        nonce: ch.nonce,
        secret: "rd-huge",
      });
    }
    const hugeBlocks = Array.from({ length: 96 }, () => "Z".repeat(16_000));
    const pushed = await store.queuePush(
      {
        toFpr: bob.fpr,
        fromFpr: alice.fpr,
        msgId: "RD_HUGE_1536K",
        blocks: hugeBlocks,
        createdAt: fixedNow,
        expiresAt: fixedNow + 60_000,
      },
      100,
      fixedNow,
    );
    expect(pushed.ok).toBe(true);

    for (const budget of [65_536, 1_499_999]) {
      stats.peekEvalCalls = 0;
      stats.peekDataBodyReads = 0;
      stats.peekJsonDecodes = 0;
      const page = await engine.sync(bob.fpr, { omitMembers: true, maxBytes: budget });
      expect(page.messages).toHaveLength(0);
      expect(page.has_more).toBe(true);
      expect(stats.peekDataBodyReads).toBe(0);
      expect(stats.peekJsonDecodes).toBe(0);
      expect(stats.peekEvalCalls).toBeLessThanOrEqual(2);
    }

    stats.peekEvalCalls = 0;
    stats.peekDataBodyReads = 0;
    stats.peekJsonDecodes = 0;
    const tombPage = await engine.sync(bob.fpr, { omitMembers: true, maxBytes: 1_500_000 });
    expect(tombPage.messages).toHaveLength(1);
    expect(tombPage.messages[0].oversized).toBe(true);
    expect(tombPage.messages[0].blocks).toEqual([]);
    expect(tombPage.messages[0].msg_id).toBe("RD_HUGE_1536K");
    expect(stats.peekDataBodyReads).toBe(0);
    expect(stats.peekJsonDecodes).toBe(0);
    expect(stats.peekEvalCalls).toBeLessThanOrEqual(2);
  });

  it("handles group admin join approval, isolated pending_token, role authority, kick, and owner succession on UpstashRedisStore", async () => {
    const seededKeys: string[] = [];
    const mockFetch = createMockUpstashFetch({
      seed: () => {
        // placeholder to inspect via custom wrapper below
      },
    });
    const inspectedFetch: typeof fetch = async (input, init) => {
      if (init?.body) {
        const parsed = JSON.parse(String(init.body)) as Array<string | number>;
        if (String(parsed[0]).toUpperCase() === "SET") seededKeys.push(String(parsed[1]));
      }
      return mockFetch(input, init);
    };
    const store = new UpstashRedisStore({
      restUrl: "https://mock.upstash.io",
      restToken: "mock-token",
      keyPrefix: "pigeon:test:approval-grp:",
      fetchImpl: inspectedFetch,
    });
    const handler = createVercelRoomHandler({
      env: {
        ROOM_MODE: "group",
        ROOM_NAME: "Vercel 审批群",
        ROOM_SECRET: "vc-grp-secret",
        JOIN_APPROVAL: "true",
      },
      store,
    });

    const post = async (route: string, body: unknown, token?: string) =>
      handler(
        new Request(`https://vc-room.vercel.app/api/room?r=${route}`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            ...(token ? { Authorization: `Bearer ${token}` } : {}),
          },
          body: JSON.stringify(body),
        }),
      );

    // Health exposes boolean join_approval only
    const h = (await (await handler(new Request("https://vc-room.vercel.app/api/health"))).json()) as Record<
      string,
      unknown
    >;
    expect(h.join_approval).toBe(true);
    expect("admin_fprs" in h).toBe(false);

    // 1. Alice joins first → atomic founding owner
    const chA = (await (await post("challenge", {})).json()) as { nonce: string };
    const jARes = await post("join", {
      fingerprint: alice.fpr,
      public_key: alice.pub,
      sig_b64: await sign(alice, "pigeon-room-join", chA.nonce),
      nonce: chA.nonce,
      secret: "vc-grp-secret",
    });
    expect(jARes.status).toBe(200);
    const jA = (await jARes.json()) as { token: string; room: { members: Array<{ role?: string }> } };
    expect(jA.room.members[0].role).toBe("owner");

    // 2. Bob joins → 202 pending_approval, zero leaks
    const chB = (await (await post("challenge", {})).json()) as { nonce: string };
    const jBRes = await post("join", {
      fingerprint: bob.fpr,
      public_key: bob.pub,
      sig_b64: await sign(bob, "pigeon-room-join", chB.nonce),
      nonce: chB.nonce,
      secret: "vc-grp-secret",
      note: "Vercel 申请人",
    });
    expect(jBRes.status).toBe(202);
    const jB = (await jBRes.json()) as Record<string, unknown>;
    expect(jB.status).toBe("pending_approval");
    expect("members" in jB).toBe(false);
    expect("token" in jB).toBe(false);
    const bobPendingToken = String(jB.pending_token);

    // pending_token strictly isolated from member endpoints
    expect((await post("sync", {}, bobPendingToken)).status).toBe(401);
    expect((await post("admin/pending", {}, bobPendingToken)).status).toBe(401);
    expect(((await (await post("join-status", {}, bobPendingToken)).json()) as { status: string }).status).toBe(
      "pending",
    );

    // 3. Alice lists pending & approves Bob (missing expected_requested_at fails closed)
    const listRes = (await (await post("admin/pending", {}, jA.token)).json()) as {
      total: number;
      pending: Array<{ fingerprint: string; requested_at: number }>;
    };
    expect(listRes.total).toBe(1);
    expect((await post("admin/approve", { fingerprint: bob.fpr }, jA.token)).status).toBe(409);
    const bobReqAt = listRes.pending.find((p) => p.fingerprint === bob.fpr)!.requested_at;
    expect((await post("admin/approve", { fingerprint: bob.fpr, expected_requested_at: bobReqAt }, jA.token)).status).toBe(200);
    expect(((await (await post("join-status", {}, bobPendingToken)).json()) as { status: string }).status).toBe(
      "approved",
    );

    // Bob authenticates with signature /api/auth
    const chBAuth = (await (await post("challenge", {})).json()) as { nonce: string };
    const aBRes = await post("auth", {
      fingerprint: bob.fpr,
      sig_b64: await sign(bob, "pigeon-room-auth", chBAuth.nonce),
      nonce: chBAuth.nonce,
    });
    expect(aBRes.status).toBe(200);
    const aB = (await aBRes.json()) as { token: string; pending_join_count?: number };
    expect(aB.pending_join_count).toBeUndefined();

    // 4. Alice promotes Bob to admin; Carol applies and cancels
    expect((await post("admin/role", { fingerprint: bob.fpr, role: "admin" }, jA.token)).status).toBe(200);
    const chC = (await (await post("challenge", {})).json()) as { nonce: string };
    const jCRes = await post("join", {
      fingerprint: charlie.fpr,
      public_key: charlie.pub,
      sig_b64: await sign(charlie, "pigeon-room-join", chC.nonce),
      nonce: chC.nonce,
      secret: "vc-grp-secret",
    });
    expect(jCRes.status).toBe(202);
    const jC = (await jCRes.json()) as { pending_token: string };
    expect((await post("join-cancel", {}, jC.pending_token)).status).toBe(200);
    expect((await post("join-status", {}, jC.pending_token)).status).toBe(401);

    // 5. Alice leaves → admin Bob automatically promoted to owner
    expect((await post("leave", {}, jA.token)).status).toBe(200);
    const syncB = (await (await post("sync", {}, aB.token)).json()) as {
      room: { members: Array<{ fingerprint: string; role?: string }> };
      pending_join_count?: number;
    };
    expect(syncB.room.members.find((m) => m.fingerprint === bob.fpr)?.role).toBe("owner");
    expect(syncB.pending_join_count).toBe(0);

    // Verify all keys stayed strictly under keyPrefix
    for (const k of seededKeys) {
      expect(k.startsWith("pigeon:test:approval-grp:")).toBe(true);
    }

    // AUDIT-P1-02: Bob被批准后被踢出，其旧 pending_token 绝不可再返回 "approved"
    const chBRe = (await (await post("challenge", {})).json()) as { nonce: string };
    const reJoinB = (await (
      await post("join", {
        fingerprint: bob.fpr,
        public_key: bob.pub,
        sig_b64: await sign(bob, "pigeon-room-join", chBRe.nonce),
        nonce: chBRe.nonce,
        secret: "vc-grp-secret",
      })
    ).json()) as { token?: string };
    expect(reJoinB.token).toBeTruthy();

    // Charlie re-applies, gets approved, then kicked → old pending_token MUST return 401
    const chC2 = (await (await post("challenge", {})).json()) as { nonce: string };
    const c2Pending = (await (
      await post("join", {
        fingerprint: charlie.fpr,
        public_key: charlie.pub,
        sig_b64: await sign(charlie, "pigeon-room-join", chC2.nonce),
        nonce: chC2.nonce,
        secret: "vc-grp-secret",
      })
    ).json()) as { pending_token: string; requested_at: number };
    // P1-08: replacement application advances requested_at; stale approve/reject return 409 pending_conflict
    const chC3 = (await (await post("challenge", {})).json()) as { nonce: string };
    const c3Pending = (await (
      await post("join", {
        fingerprint: charlie.fpr,
        public_key: charlie.pub,
        sig_b64: await sign(charlie, "pigeon-room-join", chC3.nonce),
        nonce: chC3.nonce,
        secret: "vc-grp-secret",
      })
    ).json()) as { pending_token: string; requested_at: number };
    expect(c3Pending.requested_at).toBeGreaterThan(c2Pending.requested_at);
    expect(
      (await post("admin/approve", { fingerprint: charlie.fpr, expected_requested_at: c2Pending.requested_at }, reJoinB.token)).status,
    ).toBe(409);
    expect(
      (await post("admin/reject", { fingerprint: charlie.fpr, reason: "stale", expected_requested_at: c2Pending.requested_at }, reJoinB.token)).status,
    ).toBe(409);
    expect(
      (await post("admin/approve", { fingerprint: charlie.fpr, expected_requested_at: c3Pending.requested_at }, reJoinB.token)).status,
    ).toBe(200);
    expect(((await (await post("join-status", {}, c3Pending.pending_token)).json()) as { status: string }).status).toBe(
      "approved",
    );
    expect((await post("admin/kick", { fingerprint: charlie.fpr }, reJoinB.token)).status).toBe(200);
    expect((await post("join-status", {}, c3Pending.pending_token)).status).toBe(401);

    // P1-06: Redis normalizes pre-existing duplicate owners when fixedOwners is empty
    const dupMock = createMockUpstashFetch({
      seed: ({ hashes }) => {
        hashes.set(
          "pigeon:test:dup:members",
          new Map([
            [bob.fpr, JSON.stringify({ fingerprint: bob.fpr, publicKey: "pk", bundle: null, joinedAt: 20, updatedAt: 20, gen: 1, role: "owner" })],
            [alice.fpr, JSON.stringify({ fingerprint: alice.fpr, publicKey: "pk", bundle: null, joinedAt: 10, updatedAt: 10, gen: 1, role: "owner" })],
            [charlie.fpr, JSON.stringify({ fingerprint: charlie.fpr, publicKey: "pk", bundle: null, joinedAt: 30, updatedAt: 30, gen: 1, role: "member" })],
          ]),
        );
      },
    });
    const dupRedis = new UpstashRedisStore({
      restUrl: "https://mock.upstash.io",
      restToken: "mock-token",
      keyPrefix: "pigeon:test:dup:",
      fetchImpl: dupMock,
    });
    const normalized = await dupRedis.reconcileOwners({ mode: "group", fixedOwners: [] });
    expect(normalized.find((m) => m.fingerprint === alice.fpr)?.role).toBe("owner");
    expect(normalized.find((m) => m.fingerprint === bob.fpr)?.role).toBe("admin");
    expect(normalized.find((m) => m.fingerprint === charlie.fpr)?.role).toBe("member");
  });

  it("AUDIT-P2-01: UpstashRedisStore rejects expired pending requests and prunes expired pending_decisions on write", async () => {
    let decisionMapRef: Map<string, string> | undefined;
    let pendingMapRef: Map<string, string> | undefined;
    const ownerFpr = "f".repeat(40);
    const mockFetch = createMockUpstashFetch({
      seed: ({ hashes }) => {
        hashes.set(
          "pigeon:test:p2:members",
          new Map([
            [ownerFpr, JSON.stringify({ fingerprint: ownerFpr, publicKey: "pk", bundle: null, joinedAt: 1, updatedAt: 1, gen: 1, role: "owner" })],
          ]),
        );
        decisionMapRef = new Map([
          ["expired-dec-fpr", JSON.stringify({ fingerprint: "expired-dec-fpr", status: "rejected", reason: "", decidedAt: 1, expiresAt: 100 })],
        ]);
        pendingMapRef = new Map([
          ["a".repeat(40), JSON.stringify({ fingerprint: "a".repeat(40), publicKey: "pk", bundle: null, displayName: "A", note: "", requestedAt: 1, expiresAt: 500 })],
        ]);
        hashes.set("pigeon:test:p2:pending_decisions", decisionMapRef);
        hashes.set("pigeon:test:p2:pending_joins", pendingMapRef);
      },
    });
    const store = new UpstashRedisStore({
      restUrl: "https://mock.upstash.io",
      restToken: "mock-token",
      keyPrefix: "pigeon:test:p2:",
      fetchImpl: mockFetch,
    });
    const res = await store.pendingRejectAtomic({
      actorFpr: ownerFpr,
      policy: { mode: "group", fixedOwners: null },
      targetFpr: "a".repeat(40),
      reason: "late reject",
      now: 1000,
      decisionExpiresAt: 5000,
    });
    expect(res).toEqual({ status: "not_found" });
    expect(pendingMapRef?.has("a".repeat(40))).toBe(false);
    expect(decisionMapRef?.has("expired-dec-fpr")).toBe(false);
  });

  it("P2-01/P1-08/P1-09: conditional Redis expiry cleanup preserves fresh resubmission, and Lua enforces actor role and approved cancel", async () => {
    const ownerFpr = "1".repeat(40);
    const adminFpr = "2".repeat(40);
    const applicantFpr = "3".repeat(40);
    const expiredRaw = JSON.stringify({
      fingerprint: applicantFpr,
      publicKey: "pk-old",
      bundle: null,
      displayName: "Old",
      note: "",
      requestedAt: 10,
      expiresAt: 500,
    });
    const freshRaw = JSON.stringify({
      fingerprint: applicantFpr,
      publicKey: "pk-new",
      bundle: null,
      displayName: "New",
      note: "",
      requestedAt: 2000,
      expiresAt: 9000,
    });

    const baseMock = createMockUpstashFetch({
      seed: ({ hashes, strings }) => {
        hashes.set(
          "pigeon:test:r:members",
          new Map([
            [ownerFpr, JSON.stringify({ fingerprint: ownerFpr, publicKey: "pk", bundle: null, joinedAt: 1, updatedAt: 1, gen: 1, role: "owner" })],
            [adminFpr, JSON.stringify({ fingerprint: adminFpr, publicKey: "pk", bundle: null, joinedAt: 2, updatedAt: 2, gen: 1, role: "admin" })],
          ]),
        );
        hashes.set("pigeon:test:r:pending_joins", new Map([[applicantFpr, expiredRaw]]));
        strings.set("pigeon:test:r:pending_session:tokhash", applicantFpr);
      },
    });

    // Intercept the first HGET to simulate a concurrent resubmission landing before expiry cleanup
    let injectedFresh = false;
    const racingFetch: typeof fetch = async (input, init) => {
      const body = JSON.parse(String(init?.body ?? "[]")) as unknown[];
      const res = await baseMock(input, init);
      if (!injectedFresh && body[0] === "HGET" && String(body[1]).endsWith("pending_joins")) {
        injectedFresh = true;
        await baseMock(input, {
          ...init,
          body: JSON.stringify(["HSET", String(body[1]), applicantFpr, freshRaw]),
        });
      }
      return res;
    };

    const store = new UpstashRedisStore({
      restUrl: "https://mock.upstash.io",
      restToken: "mock-token",
      keyPrefix: "pigeon:test:r:",
      fetchImpl: racingFetch,
    });
    // pendingGet sees expiredRaw, triggers LUA_HASH_DEL_IF_EXPIRED, MUST NOT delete freshRaw!
    expect(await store.pendingGet(applicantFpr, 1000)).toBeNull();
    expect((await store.pendingGet(applicantFpr, 2500))?.displayName).toBe("New");

    // P1-08: demoted admin cannot approve inside Lua
    await store.memberSetRoleAtomic({
      actorFpr: ownerFpr,
      policy: { mode: "group", fixedOwners: null },
      targetFpr: adminFpr,
      nextRole: "member",
    });
    expect(
      await store.pendingApproveAtomic({
        actorFpr: adminFpr,
        policy: { mode: "group", fixedOwners: null },
        targetFpr: applicantFpr,
        maxMembers: 10,
        now: 2500,
        decisionExpiresAt: 99999,
      }),
    ).toEqual({ status: "forbidden" });

    // Owner approves; cancel with original token MUST return already_approved
    const approved = await store.pendingApproveAtomic({
      actorFpr: ownerFpr,
      policy: { mode: "group", fixedOwners: null },
      targetFpr: applicantFpr,
      maxMembers: 10,
      now: 2500,
      decisionExpiresAt: 99999,
    });
    expect(approved.status).toBe("approved");
    expect(await store.pendingCancelAtomic({ tokenHash: "tokhash", now: 2600 })).toEqual({
      status: "already_approved",
      fingerprint: applicantFpr,
    });
  });
});
