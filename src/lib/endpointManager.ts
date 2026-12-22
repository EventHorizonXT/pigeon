// 多端点房间管理器：并发管理多个独立的 Cloudflare Workers / Vercel 单房间连接
// 保证已移除/重连的旧客户端回调不再污染状态，且暴露显式 ACK 与立即同步接口。
import { RoomClient, type RoomPendingApprovalEvent, type RoomSendFailureRecipient, type RoomStateEvent } from "./roomClient";
import type { RelayIdentitySource, WebSocketLike } from "./relay";
import type { RoomEndpoint, RoomEndpointRuntime } from "./types";

export interface EndpointManagerHandlers {
  onRuntimeChange: (endpointId: string, runtime: RoomEndpointRuntime) => void;
  onRoomState: (endpoint: RoomEndpoint, state: RoomStateEvent) => void | Promise<void>;
  onPendingApproval?: (endpoint: RoomEndpoint, info: RoomPendingApprovalEvent) => void;
  onPendingJoinsUpdated?: (endpoint: RoomEndpoint, count: number) => void;
  onJoinDecision?: (endpoint: RoomEndpoint, status: "approved" | "rejected", reason?: string) => void;
  onMessage: (
    endpoint: RoomEndpoint,
    from: string,
    msgId: string,
    blocks: string[],
    createdAt: number,
    queueId?: string,
  ) => void | Promise<void>;
  onSentAck: (
    endpointId: string,
    msgId: string,
    delivered: number,
    queued: number,
    failedRecipients?: RoomSendFailureRecipient[],
  ) => void;
  onSendError?: (endpointId: string, msgId: string, code: string, message: string) => void;
  onError?: (endpoint: RoomEndpoint, code: string, message: string, fatal: boolean) => void;
}

export interface EndpointManagerOptions {
  identity: RelayIdentitySource;
  handlers: EndpointManagerHandlers;
  getToken: (url: string) => string | null;
  setToken: (url: string, token: string) => void;
  fetchImpl?: typeof fetch;
  socketFactory?: (url: string) => WebSocketLike;
  /** P1-06: 仅显式允许非回环明文 http/ws 时开启（默认 false） */
  allowInsecure?: boolean;
}

export class EndpointManager {
  private readonly clients = new Map<string, RoomClient>();
  private readonly endpoints = new Map<string, RoomEndpoint>();
  private readonly runtimes = new Map<string, RoomEndpointRuntime>();
  private readonly opts: EndpointManagerOptions;

  constructor(opts: EndpointManagerOptions) {
    this.opts = opts;
  }

  getRuntime(endpointId: string): RoomEndpointRuntime | undefined {
    return this.runtimes.get(endpointId);
  }

  /** 启动或重新连接一个端点 */
  connect(endpoint: RoomEndpoint, opts?: { preferAuth?: boolean }): void {
    this.endpoints.set(endpoint.id, endpoint);
    const existing = this.clients.get(endpoint.id);
    if (existing) {
      existing.disconnect();
      this.clients.delete(endpoint.id);
    }

    const isTerminalApproval = endpoint.approvalStatus === "rejected" || endpoint.approvalStatus === "expired";
    const baseRuntime: RoomEndpointRuntime = {
      endpointId: endpoint.id,
      status:
        endpoint.approvalStatus === "pending"
          ? "pending_approval"
          : isTerminalApproval
            ? "error"
            : "connecting",
      transport: endpoint.transport,
      mode: endpoint.mode,
      roomName: endpoint.name,
      maxMembers: endpoint.mode === "dm" ? 2 : 128,
      members: [],
      onlineFprs: [],
      limits: endpoint.limits,
      roomScope: null,
      lastError:
        endpoint.approvalStatus === "rejected"
          ? endpoint.approvalReason
            ? `管理员已拒绝你的入群申请：${endpoint.approvalReason}`
            : "管理员已拒绝你的入群申请"
          : endpoint.approvalStatus === "expired"
            ? endpoint.approvalReason || "入群申请已过期或已失效，请重新申请"
            : null,
      lastSyncAt: null,
    };
    this.runtimes.set(endpoint.id, baseRuntime);
    this.opts.handlers.onRuntimeChange(endpoint.id, { ...baseRuntime });

    // 待审批、已拒绝或已过期的群端点严禁启动成员 WS / HTTP sync 轮询，仅由等待页受控查询审批状态
    if (endpoint.approvalStatus === "pending" || isTerminalApproval) {
      return;
    }

    const isCurrent = (c: RoomClient) => this.clients.get(endpoint.id) === c;

    const client = new RoomClient({
      url: endpoint.url,
      secret: endpoint.secret,
      preferredTransport: endpoint.transport,
      expectedMode: endpoint.mode,
      joinNote: endpoint.pendingNote ?? undefined,
      preferAuth:
        opts?.preferAuth ??
        (endpoint.wasApproved === true ||
          (endpoint.mode === "group" &&
            !isTerminalApproval &&
            endpoint.wasApproved === undefined &&
            Boolean(endpoint.groupId))),
      allowInsecure: this.opts.allowInsecure ?? false,
      identity: this.opts.identity,
      fetchImpl: this.opts.fetchImpl,
      socketFactory: this.opts.socketFactory,
      getToken: () => this.opts.getToken(endpoint.url),
      setToken: (t) => this.opts.setToken(endpoint.url, t),
      handlers: {
        onStatus: (status, info) => {
          if (!isCurrent(client)) return;
          const prev = this.runtimes.get(endpoint.id) ?? baseRuntime;
          const next: RoomEndpointRuntime = {
            ...prev,
            status,
            transport: info?.transport ?? prev.transport,
            mode: info?.mode ?? prev.mode,
            roomName: info?.roomName ?? prev.roomName,
            limits: info?.limits ?? prev.limits,
            roomScope: info?.roomScope !== undefined ? info.roomScope : prev.roomScope,
            lastError: status === "online" ? null : info?.error !== undefined ? info.error : prev.lastError,
          };
          this.runtimes.set(endpoint.id, next);
          this.opts.handlers.onRuntimeChange(endpoint.id, { ...next });
        },
        onRoomState: async (state) => {
          if (!isCurrent(client)) return;
          const currentEp = this.endpoints.get(endpoint.id) ?? endpoint;
          // P1-17: 再次校验模式一致，防止快照篡改写入运行态与本地通讯录
          if (state.mode !== currentEp.mode) {
            const msg = `房间模式与本地绑定不一致（预期 ${currentEp.mode}，收到 ${state.mode}），已中止同步`;
            const prev = this.runtimes.get(endpoint.id) ?? baseRuntime;
            const errRuntime: RoomEndpointRuntime = { ...prev, status: "error", lastError: msg };
            this.runtimes.set(endpoint.id, errRuntime);
            this.opts.handlers.onRuntimeChange(endpoint.id, { ...errRuntime });
            this.opts.handlers.onError?.(currentEp, "mode_mismatch", msg, true);
            client.disconnect();
            return;
          }
          const prev = this.runtimes.get(endpoint.id) ?? baseRuntime;
          const myFpr = (this.opts.identity.getFingerprint() ?? "").replace(/[\s:-]+/g, "").toLowerCase();
          const myRole = state.members.find((m) => m.fingerprint.toLowerCase() === myFpr)?.role ?? prev.myRole;
          const isAdmin = myRole === "owner" || myRole === "admin";
          const nextPendingCount = isAdmin
            ? state.pendingJoinCount !== undefined
              ? state.pendingJoinCount
              : prev.pendingJoinCount
            : undefined;
          const next: RoomEndpointRuntime = {
            ...prev,
            mode: state.mode,
            roomName: state.roomName || prev.roomName,
            maxMembers: state.maxMembers,
            members: state.members,
            onlineFprs: state.online,
            myRole,
            pendingJoinCount: nextPendingCount,
            pendingJoins: isAdmin ? prev.pendingJoins : undefined,
            lastError: null,
            lastSyncAt: Date.now(),
          };
          this.runtimes.set(endpoint.id, next);
          this.opts.handlers.onRuntimeChange(endpoint.id, { ...next });
          await this.opts.handlers.onRoomState(currentEp, state);
        },
        onPendingApproval: (info) => {
          if (!isCurrent(client)) return;
          const currentEp = this.endpoints.get(endpoint.id) ?? endpoint;
          this.opts.handlers.onPendingApproval?.(currentEp, info);
        },
        onPendingJoinsUpdated: (count) => {
          if (!isCurrent(client)) return;
          const currentEp = this.endpoints.get(endpoint.id) ?? endpoint;
          const prev = this.runtimes.get(endpoint.id) ?? baseRuntime;
          const next: RoomEndpointRuntime = { ...prev, pendingJoinCount: count };
          this.runtimes.set(endpoint.id, next);
          this.opts.handlers.onRuntimeChange(endpoint.id, { ...next });
          this.opts.handlers.onPendingJoinsUpdated?.(currentEp, count);
        },
        onJoinDecision: (status, reason) => {
          if (!isCurrent(client)) return;
          const currentEp = this.endpoints.get(endpoint.id) ?? endpoint;
          this.opts.handlers.onJoinDecision?.(currentEp, status, reason);
        },
        onMessage: async (from, msgId, blocks, createdAt, queueId) => {
          if (!isCurrent(client)) return;
          const currentEp = this.endpoints.get(endpoint.id) ?? endpoint;
          await this.opts.handlers.onMessage(currentEp, from, msgId, blocks, createdAt, queueId);
        },
        onSentAck: (msgId, delivered, queued, failedRecipients) => {
          if (!isCurrent(client)) return;
          this.opts.handlers.onSentAck(endpoint.id, msgId, delivered, queued, failedRecipients);
        },
        onSendError: (msgId, code, message) => {
          if (!isCurrent(client)) return;
          this.opts.handlers.onSendError?.(endpoint.id, msgId, code, message);
        },
        onError: (code, message, fatal) => {
          if (!isCurrent(client)) return;
          const currentEp = this.endpoints.get(endpoint.id) ?? endpoint;
          this.opts.handlers.onError?.(currentEp, code, message, fatal);
        },
      },
    });

    this.clients.set(endpoint.id, client);
    client.connect();
  }

  /** 更新端点元数据引用（如绑定 contactId 后刷新） */
  updateEndpointMeta(endpoint: RoomEndpoint): void {
    if (this.endpoints.has(endpoint.id)) {
      this.endpoints.set(endpoint.id, endpoint);
    }
  }

  send(endpointId: string, msgId: string, blocks: string[]): boolean {
    const client = this.clients.get(endpointId);
    if (!client) return false;
    return client.send(msgId, blocks);
  }

  async ack(endpointId: string, queueIds: string[]): Promise<void> {
    const client = this.clients.get(endpointId);
    if (!client || queueIds.length === 0) return;
    await client.ack(queueIds);
  }

  /** 广播推送本机最新 bundle 到所有在线房间端点，返回成功推送数量 */
  async pushBundleToAll(): Promise<{ pushed: number; total: number }> {
    const clients = [...this.clients.values()];
    let pushed = 0;
    await Promise.all(
      clients.map(async (c) => {
        try {
          if (await c.pushBundleNow()) pushed += 1;
        } catch {
          // 忽略单个离线端点
        }
      }),
    );
    return { pushed, total: clients.length };
  }

  disconnect(endpointId: string): void {
    const client = this.clients.get(endpointId);
    this.clients.delete(endpointId);
    this.endpoints.delete(endpointId);
    this.runtimes.delete(endpointId);
    if (client) {
      client.disconnect();
    }
  }

  /** 确认退出服务端房间；若服务端未确认则抛错且保持本地端点与连接，不静默删数据（P1-9） */
  async leaveAndDisconnect(endpointId: string): Promise<void> {
    const client = this.clients.get(endpointId);
    if (!client) {
      throw new Error("未连接到房间节点，无法确认服务端退出；请先重连或仅移除本机");
    }
    await client.leave();
    this.clients.delete(endpointId);
    this.endpoints.delete(endpointId);
    this.runtimes.delete(endpointId);
  }

  disconnectAll(): void {
    const list = [...this.clients.values()];
    this.clients.clear();
    this.endpoints.clear();
    this.runtimes.clear();
    for (const client of list) {
      client.disconnect();
    }
  }
}
