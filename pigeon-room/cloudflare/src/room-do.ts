// Cloudflare Durable Object：单房间端到端加密中继（WebSocket Hibernation + SQLite + HTTP 降级）
import { DurableObject } from "cloudflare:workers";
import {
  RoomEngine,
  RoomError,
  isPendingJoinResponse,
  parseRoomConfig,
  type RoomEnvVars,
  type RoomSnapshot,
  type WireMessage,
} from "./core/index.js";
import { DurableObjectSqliteStore, migrateRoomSchema } from "./sqlite-store.js";

export interface CloudflareRoomEnv extends RoomEnvVars {
  ROOM: DurableObjectNamespace<PigeonRoomDO>;
}

interface WsAttachment {
  nonce: string;
  fpr: string | null;
  pendingFpr?: string | null;
  scope?: string;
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

export class PigeonRoomDO extends DurableObject<CloudflareRoomEnv> {
  private readonly store: DurableObjectSqliteStore;
  private readonly engine: RoomEngine | null = null;
  private readonly configError: RoomError | null = null;

  constructor(ctx: DurableObjectState, env: CloudflareRoomEnv) {
    super(ctx, env);
    const txSync =
      typeof ctx.storage.transactionSync === "function"
        ? <T>(fn: () => T): T => ctx.storage.transactionSync(fn)
        : undefined;
    this.store = new DurableObjectSqliteStore(ctx.storage.sql, txSync);
    try {
      const config = parseRoomConfig(env);
      this.engine = new RoomEngine({
        config,
        store: this.store,
        transports: ["ws", "http"],
        live: {
          deliverMessage: (recipientFpr, msg) => this.deliverLiveMessage(recipientFpr, msg),
          broadcastRoomState: (room, online, excludeFpr, pendingJoinCount) =>
            this.broadcastRoomState(room, online, excludeFpr, pendingJoinCount),
          notifyPendingJoinsUpdated: (pendingJoinCount) => {
            this.ctx.waitUntil(this.notifyPendingJoinsUpdated(pendingJoinCount));
          },
          notifyJoinDecision: (targetFpr, status, reason) =>
            this.notifyJoinDecision(targetFpr, status, reason),
          listLiveOnlineFprs: () => this.listSocketOnlineFprs(),
          disconnectMember: (fpr, reason) => this.disconnectMemberSockets(fpr, reason),
        },
      });
    } catch (err) {
      this.configError =
        err instanceof RoomError
          ? err
          : new RoomError("bad_config", "房间配置无效", 500);
    }
    ctx.blockConcurrencyWhile(async () => {
      migrateRoomSchema(this.ctx.storage.sql);
      if (this.engine) {
        await this.engine.reconcileOwnersOnStart();
      }
    });
  }

  private requireEngine(): RoomEngine {
    if (this.configError || !this.engine) {
      throw this.configError ?? new RoomError("bad_config", "房间配置无效", 500);
    }
    return this.engine;
  }

  private getAttachment(ws: WebSocket): WsAttachment {
    const raw = ws.deserializeAttachment() as WsAttachment | null;
    return raw ?? { nonce: "", fpr: null };
  }

  private setAttachment(ws: WebSocket, att: WsAttachment): void {
    ws.serializeAttachment(att);
  }

  private listSocketOnlineFprs(): string[] {
    const set = new Set<string>();
    for (const ws of this.ctx.getWebSockets()) {
      const att = this.getAttachment(ws);
      if (att.fpr) set.add(att.fpr);
    }
    return [...set];
  }

  private disconnectMemberSockets(fpr: string, reason = "revoked"): void {
    for (const ws of this.ctx.getWebSockets()) {
      const att = this.getAttachment(ws);
      if (att.fpr === fpr) {
        this.setAttachment(ws, { nonce: "", fpr: null, pendingFpr: null, scope: att.scope });
        try {
          const message =
            reason === "kicked" ? "你已被群管理员移出该房间" : "你的成员会话已被终止";
          ws.send(JSON.stringify({ type: "error", code: reason, message }));
        } catch {
          // 忽略发送失败
        }
        try {
          ws.close(4001, reason);
        } catch {
          // 忽略关闭失败
        }
      }
    }
  }

  private async notifyPendingJoinsUpdated(pendingJoinCount: number): Promise<void> {
    if (!this.engine) return;
    const adminFprs = await this.engine.listAdminFprs();
    if (adminFprs.size === 0) return;
    const payload = JSON.stringify({ type: "pending_joins_updated", pending_join_count: pendingJoinCount });
    for (const ws of this.ctx.getWebSockets()) {
      const att = this.getAttachment(ws);
      if (!att.fpr || !adminFprs.has(att.fpr)) continue;
      try {
        ws.send(payload);
      } catch {
        // 忽略关闭中的 socket
      }
    }
  }

  private notifyJoinDecision(targetFpr: string, status: "approved" | "rejected", reason?: string): void {
    const payload = JSON.stringify({
      type: "join_decision",
      status,
      ...(reason ? { reason } : {}),
    });
    for (const ws of this.ctx.getWebSockets()) {
      const att = this.getAttachment(ws);
      if (att.fpr || att.pendingFpr !== targetFpr) continue;
      try {
        ws.send(payload);
      } catch {
        // 忽略发送失败
      }
    }
  }

  private deliverLiveMessage(recipientFpr: string, msg: WireMessage): boolean {
    const payload = JSON.stringify({ type: "message", ...msg });
    const maxBytes = this.engine?.config.syncMaxBytes ?? 1_500_000;
    if (new TextEncoder().encode(payload).byteLength > maxBytes) {
      return false;
    }
    let delivered = false;
    for (const ws of this.ctx.getWebSockets()) {
      const att = this.getAttachment(ws);
      if (att.fpr === recipientFpr) {
        try {
          ws.send(payload);
          delivered = true;
        } catch {
          // 连接可能已失效，忽略
        }
      }
    }
    return delivered;
  }

  private serializeRoomStatePayload(
    room: RoomSnapshot,
    online: string[],
    maxBytes: number,
    pendingJoinCount?: number,
  ): string {
    const enc = new TextEncoder();
    const extra = pendingJoinCount !== undefined ? { pending_join_count: pendingJoinCount } : {};
    let payloadObj: Record<string, unknown> = { type: "room_state", room, online, ...extra };
    let payload = JSON.stringify(payloadObj);
    if (enc.encode(payload).byteLength > maxBytes && room.members.length > 1) {
      const pageMembers: RoomSnapshot["members"] = [];
      const baseLen =
        enc.encode(
          JSON.stringify({
            type: "room_state",
            room: { mode: room.mode, name: room.name, max_members: room.max_members, members: [] },
            online,
            ...extra,
            members_has_more: true,
            members_next_cursor: room.members.length,
            members_total: room.members.length,
          }),
        ).byteLength + 128;
      let used = baseLen;
      for (const m of room.members) {
        const mLen = enc.encode(JSON.stringify(m)).byteLength + 1;
        if (pageMembers.length > 0 && used + mLen > maxBytes) break;
        pageMembers.push(m);
        used += mLen;
      }
      const nextCursor = pageMembers.length;
      const hasMore = nextCursor < room.members.length;
      payloadObj = {
        type: "room_state",
        room: { mode: room.mode, name: room.name, max_members: room.max_members, members: pageMembers },
        online,
        ...extra,
        ...(hasMore ? { members_has_more: true, members_next_cursor: nextCursor, members_total: room.members.length } : {}),
      };
      payload = JSON.stringify(payloadObj);
    }
    return payload;
  }

  private broadcastRoomState(
    room: RoomSnapshot,
    online: string[],
    excludeFpr?: string,
    pendingJoinCount?: number,
  ): void {
    const allowedSet = new Set(room.members.map((m) => m.fingerprint));
    const adminSet = new Set(
      room.members.filter((m) => m.role === "owner" || m.role === "admin").map((m) => m.fingerprint),
    );
    const maxBytes = this.engine?.config.syncMaxBytes ?? 1_500_000;
    const memberPayload = this.serializeRoomStatePayload(room, online, maxBytes, undefined);
    const adminPayload =
      pendingJoinCount !== undefined
        ? this.serializeRoomStatePayload(room, online, maxBytes, pendingJoinCount)
        : memberPayload;

    for (const ws of this.ctx.getWebSockets()) {
      const att = this.getAttachment(ws);
      if (!att.fpr || att.fpr === excludeFpr) continue;
      if (!allowedSet.has(att.fpr)) {
        this.disconnectMemberSockets(att.fpr, "not_allowed");
        continue;
      }
      try {
        ws.send(adminSet.has(att.fpr) ? adminPayload : memberPayload);
      } catch {
        // 忽略关闭中的 socket
      }
    }
  }

  private async ensureCleanupAlarm(): Promise<void> {
    const existing = await this.ctx.storage.getAlarm();
    if (!existing) {
      await this.ctx.storage.setAlarm(Date.now() + 3600_000);
    }
  }

  override async alarm(): Promise<void> {
    if (!this.engine) return;
    await this.engine.purgeExpired();
    if (this.store.hasExpiringRecords()) {
      await this.ctx.storage.setAlarm(Date.now() + 3600_000);
    }
  }

  override async fetch(request: Request): Promise<Response> {
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: CORS_HEADERS });
    }

    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, "") || "/";
    const requestScope = url.origin.toLowerCase();

    try {
      const engine = this.requireEngine();
      const maxBodyBytes = engine.config.maxBodyBytes;
      const effectiveScope = engine.config.roomId ?? requestScope;

      if (path === "/health" || path === "/api/health" || path === "/") {
        return jsonResponse(engine.health({ roomScope: effectiveScope, storageReady: true }));
      }

      if (path === "/ws") {
        if (request.headers.get("Upgrade")?.toLowerCase() !== "websocket") {
          return jsonResponse({ error: { code: "upgrade_required", message: "需要 WebSocket 升级请求" } }, 426);
        }
        return await this.handleWebSocketUpgrade(effectiveScope);
      }

      if (request.method !== "POST") {
        return jsonResponse({ error: { code: "not_found", message: "未找到接口" } }, 404);
      }

      if (path === "/api/challenge") {
        const ch = await engine.issueChallenge();
        await this.ensureCleanupAlarm();
        return jsonResponse(ch);
      }

      if (path === "/api/join") {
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
        await this.ensureCleanupAlarm();
        return jsonResponse(res, isPendingJoinResponse(res) ? 202 : 200);
      }

      if (path === "/api/join-status") {
        const res = await engine.getJoinStatus(extractBearerToken(request));
        return jsonResponse(res);
      }

      if (path === "/api/join-cancel") {
        const res = await engine.cancelJoin(extractBearerToken(request));
        return jsonResponse(res);
      }

      if (path === "/api/admin/pending") {
        const fpr = await engine.authenticateToken(extractBearerToken(request));
        const res = await engine.listPendingJoins(fpr);
        return jsonResponse(res);
      }

      if (path === "/api/admin/approve") {
        const fpr = await engine.authenticateToken(extractBearerToken(request));
        const body = await readJsonBody<{ fingerprint?: string; expected_requested_at?: number }>(request, maxBodyBytes);
        const expectedRequestedAt =
          typeof body.expected_requested_at === "number" ? body.expected_requested_at : undefined;
        const res = await engine.approveJoin(fpr, String(body.fingerprint ?? ""), { expectedRequestedAt });
        await this.ensureCleanupAlarm();
        return jsonResponse(res);
      }

      if (path === "/api/admin/reject") {
        const fpr = await engine.authenticateToken(extractBearerToken(request));
        const body = await readJsonBody<{ fingerprint?: string; reason?: string; expected_requested_at?: number }>(
          request,
          maxBodyBytes,
        );
        const expectedRequestedAt =
          typeof body.expected_requested_at === "number" ? body.expected_requested_at : undefined;
        const res = await engine.rejectJoin(fpr, String(body.fingerprint ?? ""), body.reason, { expectedRequestedAt });
        await this.ensureCleanupAlarm();
        return jsonResponse(res);
      }

      if (path === "/api/admin/kick") {
        const fpr = await engine.authenticateToken(extractBearerToken(request));
        const body = await readJsonBody<{ fingerprint?: string }>(request, maxBodyBytes);
        const res = await engine.kickMember(fpr, String(body.fingerprint ?? ""));
        return jsonResponse(res);
      }

      if (path === "/api/admin/role") {
        const fpr = await engine.authenticateToken(extractBearerToken(request));
        const body = await readJsonBody<{ fingerprint?: string; role?: string }>(request, maxBodyBytes);
        const res = await engine.setMemberRole(fpr, String(body.fingerprint ?? ""), String(body.role ?? ""));
        return jsonResponse(res);
      }

      if (path === "/api/auth") {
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
        const res = await engine.auth(body, { peekQueue: true, expectedScope: effectiveScope });
        return jsonResponse(res);
      }

      if (path === "/api/send") {
        const fpr = await engine.authenticateToken(extractBearerToken(request));
        const body = await readJsonBody<{ msg_id: string; blocks: string[] }>(request, maxBodyBytes);
        const res = await engine.send(fpr, body);
        if (res.queued > 0 || res.delivered > 0) await this.ensureCleanupAlarm();
        return jsonResponse(res);
      }

      if (path === "/api/sync") {
        const fpr = await engine.authenticateToken(extractBearerToken(request));
        const body = await readJsonBody<{
          bundle?: string | null;
          max_bytes?: number;
          omit_members?: boolean;
          members_cursor?: number;
        }>(request, maxBodyBytes);
        const res = await engine.sync(fpr, {
          bundle: body.bundle,
          maxBytes: body.max_bytes,
          omitMembers: body.omit_members === true,
          membersCursor: typeof body.members_cursor === "number" ? body.members_cursor : undefined,
        });
        return jsonResponse(res);
      }

      if (path === "/api/ack") {
        const fpr = await engine.authenticateToken(extractBearerToken(request));
        const body = await readJsonBody<{ queue_ids?: string[] }>(request, maxBodyBytes);
        const res = await engine.ack(fpr, body.queue_ids ?? []);
        return jsonResponse(res);
      }

      if (path === "/api/leave") {
        const fpr = await engine.authenticateToken(extractBearerToken(request));
        const res = await engine.leave(fpr);
        return jsonResponse(res);
      }

      return jsonResponse({ error: { code: "not_found", message: "未找到接口" } }, 404);
    } catch (err) {
      return errorResponse(err);
    }
  }

  private async handleWebSocketUpgrade(scope: string): Promise<Response> {
    const engine = this.requireEngine();
    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair);

    const { nonce } = await engine.issueChallenge();
    await this.ensureCleanupAlarm();

    this.ctx.acceptWebSocket(server);
    this.setAttachment(server, { nonce, fpr: null, pendingFpr: null, scope });

    const health = engine.health({ roomScope: scope, storageReady: true });
    server.send(
      JSON.stringify({
        type: "hello",
        room_name: health.room_name,
        mode: health.mode,
        requires_secret: health.requires_secret,
        ...(health.join_approval ? { join_approval: true } : {}),
        protocol: health.protocol,
        limits: health.limits,
        room_scope: health.room_scope,
        nonce,
      }),
    );

    return new Response(null, { status: 101, webSocket: client });
  }

  override async webSocketMessage(ws: WebSocket, message: string | ArrayBuffer): Promise<void> {
    if (typeof message !== "string") {
      ws.send(JSON.stringify({ type: "error", code: "bad_frame", message: "仅支持 JSON 文本帧" }));
      return;
    }

    let frame: Record<string, unknown>;
    try {
      frame = JSON.parse(message) as Record<string, unknown>;
    } catch {
      ws.send(JSON.stringify({ type: "error", code: "bad_frame", message: "JSON 格式错误" }));
      return;
    }

    const att = this.getAttachment(ws);
    const type = typeof frame.type === "string" ? frame.type : "";
    const msgIdForErr = type === "send" && typeof frame.msg_id === "string" ? frame.msg_id : undefined;

    try {
      const engine = this.requireEngine();
      const scope = att.scope ?? engine.config.roomId ?? undefined;

      switch (type) {
        case "ping": {
          ws.send(JSON.stringify({ type: "pong" }));
          return;
        }
        case "join": {
          const res = await engine.join(
            {
              fingerprint: String(frame.fingerprint ?? ""),
              public_key: String(frame.public_key ?? ""),
              bundle: typeof frame.bundle === "string" ? frame.bundle : null,
              sig_b64: String(frame.sig_b64 ?? ""),
              nonce: att.nonce,
              secret: typeof frame.secret === "string" ? frame.secret : null,
              note: typeof frame.note === "string" ? frame.note : null,
              display_name: typeof frame.display_name === "string" ? frame.display_name : null,
              auth_v: frame.auth_v === 2 ? 2 : undefined,
              room_scope: typeof frame.room_scope === "string" ? frame.room_scope : undefined,
              members_cursor: typeof frame.members_cursor === "number" ? frame.members_cursor : undefined,
              omit_members: frame.omit_members === true,
            },
            { peekQueue: true, expectedScope: scope },
          );
          if (isPendingJoinResponse(res)) {
            const nextCh = await engine.issueChallenge();
            await this.ensureCleanupAlarm();
            // 严格保持 att.fpr 为 null，仅记录 att.pendingFpr 供后续推送无泄露的审批结果通知
            this.setAttachment(ws, { nonce: nextCh.nonce, fpr: null, pendingFpr: res.fingerprint, scope });
            ws.send(JSON.stringify({ type: "join_pending", ...res, nonce: nextCh.nonce }));
            return;
          }
          this.setAttachment(ws, { nonce: "", fpr: res.fingerprint, pendingFpr: null, scope });
          ws.send(
            JSON.stringify({
              type: "join_ok",
              token: res.token,
              room: res.room,
              online: res.online,
              queued: res.queued,
              has_more: res.has_more ?? false,
              ...(res.pending_join_count !== undefined ? { pending_join_count: res.pending_join_count } : {}),
              ...(res.members_omitted ? { members_omitted: true } : {}),
              ...(res.online_omitted ? { online_omitted: true } : {}),
              ...(res.members_has_more
                ? { members_has_more: true, members_next_cursor: res.members_next_cursor }
                : {}),
              ...(res.members_total !== undefined ? { members_total: res.members_total } : {}),
              page_end_supported: true,
            }),
          );
          for (const m of res.messages ?? []) {
            ws.send(JSON.stringify({ type: "message", ...m }));
          }
          ws.send(
            JSON.stringify({
              type: "page_end",
              has_more: res.has_more ?? false,
              count: (res.messages ?? []).length,
            }),
          );
          return;
        }
        case "auth": {
          const res = await engine.auth(
            {
              fingerprint: String(frame.fingerprint ?? ""),
              sig_b64: String(frame.sig_b64 ?? ""),
              nonce: att.nonce,
              bundle: typeof frame.bundle === "string" ? frame.bundle : null,
              auth_v: frame.auth_v === 2 ? 2 : undefined,
              room_scope: typeof frame.room_scope === "string" ? frame.room_scope : undefined,
              members_cursor: typeof frame.members_cursor === "number" ? frame.members_cursor : undefined,
              omit_members: frame.omit_members === true,
            },
            { peekQueue: true, expectedScope: scope },
          );
          this.setAttachment(ws, { nonce: "", fpr: res.fingerprint, pendingFpr: null, scope });
          ws.send(
            JSON.stringify({
              type: "auth_ok",
              token: res.token,
              room: res.room,
              online: res.online,
              queued: res.queued,
              has_more: res.has_more ?? false,
              ...(res.pending_join_count !== undefined ? { pending_join_count: res.pending_join_count } : {}),
              ...(res.members_omitted ? { members_omitted: true } : {}),
              ...(res.online_omitted ? { online_omitted: true } : {}),
              ...(res.members_has_more
                ? { members_has_more: true, members_next_cursor: res.members_next_cursor }
                : {}),
              ...(res.members_total !== undefined ? { members_total: res.members_total } : {}),
              page_end_supported: true,
            }),
          );
          for (const m of res.messages ?? []) {
            ws.send(JSON.stringify({ type: "message", ...m }));
          }
          ws.send(
            JSON.stringify({
              type: "page_end",
              has_more: res.has_more ?? false,
              count: (res.messages ?? []).length,
            }),
          );
          return;
        }
        case "resume": {
          const res = await engine.resume(String(frame.token ?? ""), {
            peekQueue: true,
            membersCursor: typeof frame.members_cursor === "number" ? frame.members_cursor : undefined,
            omitMembers: frame.omit_members === true,
          });
          this.setAttachment(ws, { nonce: "", fpr: res.fingerprint, pendingFpr: null, scope });
          ws.send(
            JSON.stringify({
              type: "auth_ok",
              token: res.token,
              room: res.room,
              online: res.online,
              queued: res.queued,
              has_more: res.has_more ?? false,
              ...(res.pending_join_count !== undefined ? { pending_join_count: res.pending_join_count } : {}),
              ...(res.members_omitted ? { members_omitted: true } : {}),
              ...(res.online_omitted ? { online_omitted: true } : {}),
              ...(res.members_has_more
                ? { members_has_more: true, members_next_cursor: res.members_next_cursor }
                : {}),
              ...(res.members_total !== undefined ? { members_total: res.members_total } : {}),
              page_end_supported: true,
            }),
          );
          for (const m of res.messages ?? []) {
            ws.send(JSON.stringify({ type: "message", ...m }));
          }
          ws.send(
            JSON.stringify({
              type: "page_end",
              has_more: res.has_more ?? false,
              count: (res.messages ?? []).length,
            }),
          );
          return;
        }
        case "send": {
          if (!att.fpr) {
            throw new RoomError("not_authed", "请先认证");
          }
          const res = await engine.send(att.fpr, {
            msg_id: String(frame.msg_id ?? ""),
            blocks: Array.isArray(frame.blocks) ? (frame.blocks as string[]) : [],
          });
          if (res.queued > 0 || res.delivered > 0) await this.ensureCleanupAlarm();
          ws.send(
            JSON.stringify({
              type: "sent_ack",
              msg_id: res.msg_id,
              delivered: res.delivered,
              queued: res.queued,
              ...(res.failed_recipients?.length ? { failed_recipients: res.failed_recipients } : {}),
            }),
          );
          return;
        }
        case "sync": {
          if (!att.fpr) {
            throw new RoomError("not_authed", "请先认证");
          }
          const res = await engine.sync(att.fpr, {
            bundle: typeof frame.bundle === "string" ? frame.bundle : null,
            maxBytes: typeof frame.max_bytes === "number" ? frame.max_bytes : undefined,
            omitMembers: frame.omit_members === true,
            membersCursor: typeof frame.members_cursor === "number" ? frame.members_cursor : undefined,
          });
          ws.send(
            JSON.stringify({
              type: "room_state",
              room: res.room,
              online: res.online,
              has_more: res.has_more ?? false,
              bundle_hash: res.bundle_hash ?? null,
              ...(res.pending_join_count !== undefined ? { pending_join_count: res.pending_join_count } : {}),
              ...(res.members_omitted ? { members_omitted: true } : {}),
              ...(res.online_omitted ? { online_omitted: true } : {}),
              ...(res.members_has_more
                ? { members_has_more: true, members_next_cursor: res.members_next_cursor }
                : {}),
              ...(res.members_total !== undefined ? { members_total: res.members_total } : {}),
              page_end_supported: true,
            }),
          );
          for (const m of res.messages) {
            ws.send(JSON.stringify({ type: "message", ...m }));
          }
          ws.send(
            JSON.stringify({
              type: "page_end",
              has_more: res.has_more ?? false,
              count: res.messages.length,
            }),
          );
          return;
        }
        case "ack": {
          if (!att.fpr) {
            throw new RoomError("not_authed", "请先认证");
          }
          const ids = Array.isArray(frame.queue_ids)
            ? frame.queue_ids.filter((x): x is string => typeof x === "string")
            : [];
          const ackSeq =
            typeof frame.ack_seq === "number" && Number.isFinite(frame.ack_seq) ? frame.ack_seq : undefined;
          const res = await engine.ack(att.fpr, ids);
          ws.send(
            JSON.stringify({
              type: "ack_ok",
              acked: res.acked,
              remaining: res.remaining,
              ...(ackSeq !== undefined ? { ack_seq: ackSeq } : {}),
            }),
          );
          return;
        }
        case "admin_pending": {
          if (!att.fpr) throw new RoomError("not_authed", "请先认证");
          const res = await engine.listPendingJoins(att.fpr);
          ws.send(JSON.stringify({ type: "admin_pending_result", ...res }));
          return;
        }
        case "admin_approve": {
          if (!att.fpr) throw new RoomError("not_authed", "请先认证");
          const expectedRequestedAt =
            typeof frame.expected_requested_at === "number" ? frame.expected_requested_at : undefined;
          const res = await engine.approveJoin(att.fpr, String(frame.fingerprint ?? ""), { expectedRequestedAt });
          await this.ensureCleanupAlarm();
          ws.send(JSON.stringify({ type: "admin_approve_result", ...res }));
          return;
        }
        case "admin_reject": {
          if (!att.fpr) throw new RoomError("not_authed", "请先认证");
          const expectedRequestedAt =
            typeof frame.expected_requested_at === "number" ? frame.expected_requested_at : undefined;
          const res = await engine.rejectJoin(
            att.fpr,
            String(frame.fingerprint ?? ""),
            typeof frame.reason === "string" ? frame.reason : undefined,
            { expectedRequestedAt },
          );
          await this.ensureCleanupAlarm();
          ws.send(JSON.stringify({ type: "admin_reject_result", ...res }));
          return;
        }
        case "admin_kick": {
          if (!att.fpr) throw new RoomError("not_authed", "请先认证");
          const res = await engine.kickMember(att.fpr, String(frame.fingerprint ?? ""));
          ws.send(JSON.stringify({ type: "admin_kick_result", ...res }));
          return;
        }
        case "admin_role": {
          if (!att.fpr) throw new RoomError("not_authed", "请先认证");
          const res = await engine.setMemberRole(
            att.fpr,
            String(frame.fingerprint ?? ""),
            String(frame.role ?? ""),
          );
          ws.send(JSON.stringify({ type: "admin_role_result", ...res }));
          return;
        }
        case "leave": {
          if (!att.fpr) {
            throw new RoomError("not_authed", "请先认证");
          }
          const fpr = att.fpr;
          this.setAttachment(ws, { nonce: "", fpr: null, pendingFpr: null, scope });
          const res = await engine.leave(fpr);
          ws.send(
            JSON.stringify({
              type: "left",
              room: res.room,
              ...(res.members_omitted ? { members_omitted: true, members_total: res.members_total } : {}),
            }),
          );
          return;
        }
        default: {
          ws.send(JSON.stringify({ type: "error", code: "bad_frame", message: `未知帧类型: ${type}` }));
        }
      }
    } catch (err) {
      if (err instanceof RoomError) {
        let nextNonce: string | undefined;
        if (!att.fpr && this.engine) {
          const ch = await this.engine.issueChallenge();
          nextNonce = ch.nonce;
          this.setAttachment(ws, { nonce: ch.nonce, fpr: null, pendingFpr: att.pendingFpr ?? null, scope: att.scope });
        }
        ws.send(
          JSON.stringify({
            type: "error",
            code: err.code,
            message: err.message,
            ...(msgIdForErr ? { msg_id: msgIdForErr } : {}),
            ...(nextNonce ? { nonce: nextNonce } : {}),
          }),
        );
      } else {
        ws.send(
          JSON.stringify({
            type: "error",
            code: "internal",
            message: "服务内部错误",
            ...(msgIdForErr ? { msg_id: msgIdForErr } : {}),
          }),
        );
      }
    }
  }

  override async webSocketClose(ws: WebSocket): Promise<void> {
    await this.handleDisconnect(ws);
  }

  override async webSocketError(ws: WebSocket): Promise<void> {
    await this.handleDisconnect(ws);
  }

  private async handleDisconnect(ws: WebSocket): Promise<void> {
    const att = this.getAttachment(ws);
    if (!att.fpr || !this.engine) return;
    const leftFpr = att.fpr;
    this.setAttachment(ws, { nonce: "", fpr: null, pendingFpr: null, scope: att.scope });
    const { room, online, pendingJoinCount } = await this.engine.buildSnapshot();
    this.broadcastRoomState(room, online, leftFpr, pendingJoinCount);
  }
}
