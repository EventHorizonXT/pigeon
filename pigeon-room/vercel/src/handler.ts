// Vercel HTTP 单房间请求处理器（标准 Web Request/Response，无框架耦合）
import {
  MemoryRoomStore,
  RoomEngine,
  RoomError,
  isPendingJoinResponse,
  parseRoomConfig,
  type RoomEnvVars,
  type RoomStore,
} from "./core/index.js";
import { UpstashRedisStore } from "./redis-store.js";

export interface VercelRoomEnv extends RoomEnvVars {
  UPSTASH_REDIS_REST_URL?: string;
  UPSTASH_REDIS_REST_TOKEN?: string;
  KV_REST_API_URL?: string;
  KV_REST_API_TOKEN?: string;
  REDIS_KEY_PREFIX?: string;
  VERCEL_PROJECT_ID?: string;
  VERCEL_ENV?: string;
  VERCEL_GIT_COMMIT_REF?: string;
  NODE_ENV?: string;
  ALLOW_MEMORY_STORE?: string;
}

const CORS_HEADERS: Record<string, string> = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization",
};

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      ...CORS_HEADERS,
    },
  });
}

function errorResponse(err: unknown): Response {
  if (err instanceof RoomError) {
    return jsonResponse({ error: { code: err.code, message: err.message } }, err.httpStatus);
  }
  return jsonResponse({ error: { code: "internal", message: "服务内部错误" } }, 500);
}

function extractBearerToken(req: Request): string {
  const auth = req.headers.get("Authorization") ?? "";
  if (auth.toLowerCase().startsWith("bearer ")) {
    return auth.slice(7).trim();
  }
  return "";
}

async function readJsonBody<T>(req: Request, maxBytes: number): Promise<T> {
  const contentLength = Number(req.headers.get("content-length") ?? "0");
  if (contentLength > maxBytes) {
    throw new RoomError("payload_too_large", "请求体超出上限", 413);
  }
  const buf = await req.arrayBuffer();
  if (buf.byteLength > maxBytes) {
    throw new RoomError("payload_too_large", "请求体超出上限", 413);
  }
  if (buf.byteLength === 0) return {} as T;
  try {
    return JSON.parse(new TextDecoder().decode(buf)) as T;
  } catch {
    throw new RoomError("bad_json", "无法解析 JSON 请求体", 400);
  }
}

function sanitizeKeySegment(raw: string | undefined): string {
  return (raw ?? "")
    .trim()
    .replace(/^:+|:+$/g, "")
    .replace(/[^a-zA-Z0-9._-]+/g, "-")
    .slice(0, 64);
}

export function resolveRedisKeyPrefix(env: VercelRoomEnv): string {
  const isProd = env.VERCEL_ENV === "production" || env.NODE_ENV === "production";
  const envScope = sanitizeKeySegment(env.VERCEL_ENV ?? env.NODE_ENV ?? "dev").toLowerCase() || "dev";
  const explicit = env.REDIS_KEY_PREFIX !== undefined ? sanitizeKeySegment(env.REDIS_KEY_PREFIX) : "";
  if (env.REDIS_KEY_PREFIX !== undefined && !explicit) {
    throw new RoomError("bad_config", "REDIS_KEY_PREFIX 不能为空或仅含非法字符", 500);
  }
  const logicalRoom = explicit || sanitizeKeySegment(env.ROOM_ID) || sanitizeKeySegment(env.VERCEL_PROJECT_ID);
  if (isProd && !logicalRoom) {
    throw new RoomError(
      "storage_not_configured",
      "生产环境必须设置 REDIS_KEY_PREFIX、ROOM_ID 或 VERCEL_PROJECT_ID 以隔离 Redis 键空间",
      503,
    );
  }
  const branchSuffix =
    envScope === "preview" && !explicit && env.VERCEL_GIT_COMMIT_REF
      ? `:${sanitizeKeySegment(env.VERCEL_GIT_COMMIT_REF)}`
      : "";
  return `pigeon:${envScope}:${logicalRoom || "room"}${branchSuffix}:`;
}

let devMemoryStore: MemoryRoomStore | null = null;

export function createStoreFromEnv(env: VercelRoomEnv): RoomStore {
  const restUrl = (env.UPSTASH_REDIS_REST_URL ?? env.KV_REST_API_URL ?? "").trim();
  const restToken = (env.UPSTASH_REDIS_REST_TOKEN ?? env.KV_REST_API_TOKEN ?? "").trim();
  if (restUrl && restToken) {
    const keyPrefix = resolveRedisKeyPrefix(env);
    return new UpstashRedisStore({ restUrl, restToken, keyPrefix });
  }
  if (env.ALLOW_MEMORY_STORE === "1") {
    if (env.VERCEL_ENV === "production" || env.NODE_ENV === "production") {
      throw new RoomError(
        "storage_not_configured",
        "生产环境禁止启用内存存储（ALLOW_MEMORY_STORE=1），请配置 Upstash Redis / Vercel KV",
        503,
      );
    }
    if (!devMemoryStore) devMemoryStore = new MemoryRoomStore();
    return devMemoryStore;
  }
  throw new RoomError(
    "storage_not_configured",
    "缺少 Upstash Redis / Vercel KV 环境变量（UPSTASH_REDIS_REST_URL 与 UPSTASH_REDIS_REST_TOKEN）",
    503,
  );
}

function isStorageReady(env: VercelRoomEnv, injectedStore?: RoomStore): boolean {
  if (injectedStore) return true;
  try {
    createStoreFromEnv(env);
    return true;
  } catch {
    return false;
  }
}

function resolveRoute(url: URL): string {
  const explicit = url.searchParams.get("r")?.trim().toLowerCase();
  if (explicit) return explicit;
  const path = url.pathname.replace(/\/+$/, "") || "/";
  if (path === "/" || path === "/health" || path === "/api/health" || path === "/api/room") {
    return "health";
  }
  if (path.startsWith("/api/")) {
    return path.slice(5).toLowerCase();
  }
  return path.slice(1).toLowerCase();
}

export function createVercelRoomHandler(opts: { env?: VercelRoomEnv; store?: RoomStore; now?: () => number } = {}) {
  return async function handleRequest(request: Request): Promise<Response> {
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: CORS_HEADERS });
    }

    const env: VercelRoomEnv = opts.env ?? (process.env as VercelRoomEnv);
    const url = new URL(request.url);
    const route = resolveRoute(url);
    const requestScope = url.origin.toLowerCase();

    try {
      const config = parseRoomConfig(env);
      const effectiveScope = config.roomId ?? requestScope;
      const maxBodyBytes = config.maxBodyBytes;

      // health 报告房间元数据、容量预算与 storage_ready 状态
      if (route === "health" && request.method === "GET") {
        const engine = new RoomEngine({
          config,
          store: opts.store ?? new MemoryRoomStore(),
          transports: ["http"],
          now: opts.now,
          roomScope: effectiveScope,
        });
        return jsonResponse(
          engine.health({
            roomScope: effectiveScope,
            storageReady: isStorageReady(env, opts.store),
          }),
        );
      }

      const store = opts.store ?? createStoreFromEnv(env);
      const engine = new RoomEngine({
        config,
        store,
        transports: ["http"],
        now: opts.now,
        roomScope: effectiveScope,
      });

      if (request.method !== "POST") {
        return jsonResponse({ error: { code: "not_found", message: "未找到接口" } }, 404);
      }

      if (route === "challenge") {
        return jsonResponse(await engine.issueChallenge());
      }

      if (route === "join") {
        const body = await readJsonBody<{
          fingerprint: string;
          public_key: string;
          bundle?: string | null;
          sig_b64: string;
          nonce: string;
          secret?: string | null;
          note?: string | null;
          display_name?: string | null;
          auth_v?: 1 | 2;
          room_scope?: string;
          members_cursor?: number;
          omit_members?: boolean;
        }>(request, maxBodyBytes);
        const res = await engine.join(body, { peekQueue: true, expectedScope: effectiveScope });
        return jsonResponse(res, isPendingJoinResponse(res) ? 202 : 200);
      }

      if (route === "join-status") {
        return jsonResponse(await engine.getJoinStatus(extractBearerToken(request)));
      }

      if (route === "join-cancel") {
        return jsonResponse(await engine.cancelJoin(extractBearerToken(request)));
      }

      if (route === "admin/pending") {
        const fpr = await engine.authenticateToken(extractBearerToken(request));
        return jsonResponse(await engine.listPendingJoins(fpr));
      }

      if (route === "admin/approve") {
        const fpr = await engine.authenticateToken(extractBearerToken(request));
        const body = await readJsonBody<{ fingerprint?: string; expected_requested_at?: number }>(request, maxBodyBytes);
        const expectedRequestedAt =
          typeof body.expected_requested_at === "number" ? body.expected_requested_at : undefined;
        return jsonResponse(await engine.approveJoin(fpr, String(body.fingerprint ?? ""), { expectedRequestedAt }));
      }

      if (route === "admin/reject") {
        const fpr = await engine.authenticateToken(extractBearerToken(request));
        const body = await readJsonBody<{ fingerprint?: string; reason?: string; expected_requested_at?: number }>(
          request,
          maxBodyBytes,
        );
        const expectedRequestedAt =
          typeof body.expected_requested_at === "number" ? body.expected_requested_at : undefined;
        return jsonResponse(await engine.rejectJoin(fpr, String(body.fingerprint ?? ""), body.reason, { expectedRequestedAt }));
      }

      if (route === "admin/kick") {
        const fpr = await engine.authenticateToken(extractBearerToken(request));
        const body = await readJsonBody<{ fingerprint?: string }>(request, maxBodyBytes);
        return jsonResponse(await engine.kickMember(fpr, String(body.fingerprint ?? "")));
      }

      if (route === "admin/role") {
        const fpr = await engine.authenticateToken(extractBearerToken(request));
        const body = await readJsonBody<{ fingerprint?: string; role?: string }>(request, maxBodyBytes);
        return jsonResponse(await engine.setMemberRole(fpr, String(body.fingerprint ?? ""), String(body.role ?? "")));
      }

      if (route === "auth") {
        const body = await readJsonBody<{
          fingerprint: string;
          sig_b64: string;
          nonce: string;
          bundle?: string | null;
          auth_v?: 1 | 2;
          room_scope?: string;
          members_cursor?: number;
          omit_members?: boolean;
        }>(request, maxBodyBytes);
        return jsonResponse(await engine.auth(body, { peekQueue: true, expectedScope: effectiveScope }));
      }

      if (route === "send") {
        const fpr = await engine.authenticateToken(extractBearerToken(request));
        const body = await readJsonBody<{ msg_id: string; blocks: string[] }>(request, maxBodyBytes);
        return jsonResponse(await engine.send(fpr, body));
      }

      if (route === "sync") {
        const fpr = await engine.authenticateToken(extractBearerToken(request));
        const body = await readJsonBody<{
          bundle?: string | null;
          max_bytes?: number;
          omit_members?: boolean;
          members_cursor?: number;
        }>(request, maxBodyBytes);
        return jsonResponse(
          await engine.sync(fpr, {
            bundle: body.bundle,
            maxBytes: body.max_bytes,
            omitMembers: body.omit_members === true,
            membersCursor: typeof body.members_cursor === "number" ? body.members_cursor : undefined,
          }),
        );
      }

      if (route === "ack") {
        const fpr = await engine.authenticateToken(extractBearerToken(request));
        const body = await readJsonBody<{ queue_ids?: string[] }>(request, maxBodyBytes);
        return jsonResponse(await engine.ack(fpr, body.queue_ids ?? []));
      }

      if (route === "leave") {
        const fpr = await engine.authenticateToken(extractBearerToken(request));
        return jsonResponse(await engine.leave(fpr));
      }

      return jsonResponse({ error: { code: "not_found", message: "未找到接口" } }, 404);
    } catch (err) {
      return errorResponse(err);
    }
  };
}
