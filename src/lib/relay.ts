// 中继客户端：连接自部署的 pigeon-relay 服务端
// 安全模型：服务端不可信，仅转发已加密的密文块；身份 = PGP 指纹，登录 = PGP 私钥签名挑战
import { signDetachedB64 } from "./pgp";

export type RelayStatus = "disconnected" | "connecting" | "online";

export interface RelayHandlers {
  onStatus?: (status: RelayStatus, serverName?: string) => void;
  onMessage?: (from: string, groupId: string | null, msgId: string, blocks: string[]) => void;
  onGroupState?: (g: { groupId: string; name: string; creator: string; members: string[] }) => void;
  onPresence?: (online: string[]) => void;
  onSentAck?: (msgId: string, to: string, queued: boolean) => void;
  onError?: (code: string, message: string) => void;
  onKey?: (fingerprint: string, publicKey: string | null) => void;
}

export interface RelayIdentitySource {
  /** 经典 OpenPGP 公钥 armor（注册用，服务器用其验证挑战签名） */
  getPgpPublicKey: () => string | null;
  /** v2 密钥束（JSON 字符串，含 PQ 公钥；可选） */
  getBundle: () => string | null;
  getFingerprint: () => string | null;
  /** 是否已解锁（可签名） */
  canSign: () => boolean;
}

/** 最小 socket 接口，测试可注入替身 */
export interface WebSocketLike {
  send(data: string): void;
  close(): void;
  onopen: (() => void) | null;
  onmessage: ((ev: { data: unknown }) => void) | null;
  onclose: (() => void) | null;
  onerror: (() => void) | null;
}

export function normalizeRelayUrl(input: string): string {
  let s = input.trim();
  if (!s) throw new Error("请输入服务器地址");
  if (/^https:\/\//.test(s)) s = "wss://" + s.slice(8);
  else if (/^http:\/\//.test(s)) s = "ws://" + s.slice(7);
  else if (!/^wss?:\/\//.test(s)) s = "ws://" + s;
  return s.replace(/\/+$/, "");
}

type PendingAuth = "none" | "resume" | "auth" | "register";

export class RelayClient {
  private ws: WebSocketLike | null = null;
  private handlers: RelayHandlers;
  private identity: RelayIdentitySource;
  private getToken: () => string | null;
  private setToken: (t: string) => void;
  private socketFactory: (url: string) => WebSocketLike;

  url = "";
  status: RelayStatus = "disconnected";
  serverName = "";
  private nonce = "";
  private closedByUser = false;
  private reconnectAttempt = 0;
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;

  constructor(opts: {
    handlers: RelayHandlers;
    identity: RelayIdentitySource;
    getToken: () => string | null;
    setToken: (t: string) => void;
    socketFactory?: (url: string) => WebSocketLike;
  }) {
    this.handlers = opts.handlers;
    this.identity = opts.identity;
    this.getToken = opts.getToken;
    this.setToken = opts.setToken;
    this.socketFactory = opts.socketFactory ?? ((u) => new WebSocket(u) as unknown as WebSocketLike);
  }

  private setStatus(s: RelayStatus, serverName?: string) {
    this.status = s;
    if (serverName) this.serverName = serverName;
    this.handlers.onStatus?.(s, this.serverName);
  }

  connect(urlInput: string) {
    this.disconnectInternal();
    this.closedByUser = false;
    this.url = normalizeRelayUrl(urlInput);
    this.openSocket();
  }

  private openSocket() {
    this.setStatus("connecting");
    try {
      this.ws = this.socketFactory(this.url + "/ws");
    } catch (e) {
      this.scheduleReconnect();
      return;
    }
    const ws = this.ws;
    ws.onopen = () => {
      /* 等 hello */
    };
    ws.onmessage = (ev) => {
      try {
        const frame = JSON.parse(String(ev.data));
        this.handleFrame(frame);
      } catch {
        /* 忽略无法解析的帧 */
      }
    };
    ws.onclose = () => {
      this.ws = null;
      if (this.closedByUser) {
        this.setStatus("disconnected");
      } else {
        this.scheduleReconnect();
      }
    };
    ws.onerror = () => {};
  }

  private scheduleReconnect() {
    this.setStatus("connecting");
    if (this.reconnectTimer) clearTimeout(this.reconnectTimer);
    const delay = Math.min(30000, 1000 * 2 ** Math.min(this.reconnectAttempt, 5));
    this.reconnectAttempt += 1;
    this.reconnectTimer = setTimeout(() => {
      if (!this.closedByUser) this.openSocket();
    }, delay);
  }

  disconnect() {
    this.closedByUser = true;
    if (this.reconnectTimer) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
    this.reconnectAttempt = 0;
    this.disconnectInternal();
  }

  private disconnectInternal() {
    if (this.ws) {
      const w = this.ws;
      this.ws = null;
      w.onclose = null;
      w.close();
    }
    if (this.status !== "disconnected") this.setStatus("disconnected");
  }

  private sendRaw(frame: Record<string, unknown>): boolean {
    if (!this.ws || this.status !== "online") return false;
    this.ws.send(JSON.stringify(frame));
    return true;
  }

  private handleFrame(frame: Record<string, unknown>) {
    const type = frame["type"] as string;
    switch (type) {
      case "hello": {
        this.serverName = (frame["server_name"] as string) ?? "";
        this.nonce = (frame["nonce"] as string) ?? "";
        this.tryAuth();
        break;
      }
      case "auth_ok": {
        this.reconnectAttempt = 0;
        const token = frame["token"] as string;
        if (token) this.setToken(token);
        this.setStatus("online", this.serverName);
        break;
      }
      case "register_ok": {
        const token = frame["token"] as string;
        if (token) this.setToken(token);
        this.setStatus("online", this.serverName);
        break;
      }
      case "message": {
        this.handlers.onMessage?.(
          frame["from"] as string,
          (frame["group_id"] as string | null) ?? null,
          frame["msg_id"] as string,
          (frame["blocks"] as string[]) ?? [],
        );
        break;
      }
      case "group_state": {
        this.handlers.onGroupState?.({
          groupId: frame["group_id"] as string,
          name: frame["name"] as string,
          creator: frame["creator"] as string,
          members: (frame["members"] as string[]) ?? [],
        });
        break;
      }
      case "presence": {
        this.handlers.onPresence?.((frame["online"] as string[]) ?? []);
        break;
      }
      case "sent_ack": {
        this.handlers.onSentAck?.(
          frame["msg_id"] as string,
          frame["to"] as string,
          frame["queued"] as boolean,
        );
        break;
      }
      case "key": {
        const fpr = frame["fingerprint"] as string;
        const publicKey = (frame["public_key"] as string | null) ?? null;
        this.keyWaiters.get(fpr)?.(publicKey);
        this.handlers.onKey?.(fpr, publicKey);
        break;
      }
      case "error": {
        const code = frame["code"] as string;
        const message = (frame["message"] as string) ?? "";
        if (code === "bad_token") {
          // 令牌失效：清掉后走完整注册/认证
          this.setToken("");
          this.tryAuth();
          return;
        }
        if (code === "unknown_account" && this.pendingAuth === "auth") {
          // 未注册过 → 走注册流程
          this.sendAuthFrame(true);
          return;
        }
        if (code === "not_authed") {
          this.tryAuth();
          return;
        }
        this.handlers.onError?.(code, message);
        break;
      }
      default:
        break;
    }
  }

  private pendingAuth: PendingAuth = "none";

  private tryAuth() {
    if (!this.identity.getFingerprint() || !this.identity.canSign()) {
      this.handlers.onError?.("locked", "私钥未解锁，无法连接服务器");
      this.disconnect();
      return;
    }
    const token = this.getToken();
    if (token) {
      this.pendingAuth = "resume";
      this.ws?.send(JSON.stringify({ type: "resume", token }));
      return;
    }
    // 无令牌：先尝试认证（未注册会被服务端引导到注册）
    this.sendAuthFrame(false);
  }

  private sendAuthFrame(register: boolean) {
    const fpr = this.identity.getFingerprint();
    if (!fpr || !this.identity.canSign()) return;
    const kind = register ? "pigeon-register" : "pigeon-auth";
    // 签名是异步的：先同步发不了，用微任务队列
    void (async () => {
      try {
        const data = new TextEncoder().encode(`${kind}:${fpr}:${this.nonce}`);
        const sig = await signDetachedB64(data);
        this.pendingAuth = register ? "register" : "auth";
        if (register) {
          const pgpPublicKey = this.identity.getPgpPublicKey();
          if (!pgpPublicKey) {
            this.handlers.onError?.("internal", "缺少公钥，无法注册");
            return;
          }
          this.ws?.send(
            JSON.stringify({
              type: "register",
              fingerprint: fpr,
              public_key: pgpPublicKey,
              bundle: this.identity.getBundle(),
              sig_b64: sig,
            }),
          );
        } else {
          this.ws?.send(JSON.stringify({ type: "auth", fingerprint: fpr, sig_b64: sig }));
        }
      } catch (e) {
        this.handlers.onError?.("internal", String(e).replace(/^Error:\s*/, ""));
      }
    })();
  }

  // ---------- 认证后的操作 ----------

  /** 发送密文块；返回是否已提交（未在线返回 false） */
  send(to: string, msgId: string, blocks: string[]): boolean {
    return this.sendRaw({ type: "send", to, msg_id: msgId, blocks });
  }

  groupCreate(name: string, members: string[]): boolean {
    return this.sendRaw({ type: "group_create", name, members });
  }

  groupAdd(groupId: string, fpr: string): boolean {
    return this.sendRaw({ type: "group_add", group_id: groupId, fpr });
  }

  groupLeave(groupId: string): boolean {
    return this.sendRaw({ type: "group_leave", group_id: groupId });
  }

  presence(fprs: string[]): boolean {
    return this.sendRaw({ type: "presence", fprs });
  }

  keyLookup(fingerprint: string): boolean {
    return this.sendRaw({ type: "key_lookup", fingerprint });
  }

  /** 一次性查询公钥（Promise 化，超时返回 null） */
  keyLookupOnce(fingerprint: string, timeoutMs = 5000): Promise<string | null> {
    return new Promise((resolve) => {
      const norm = fingerprint.trim().toLowerCase();
      let done = false;
      const finish = (pk: string | null) => {
        if (done) return;
        done = true;
        this.keyWaiters.delete(norm);
        resolve(pk);
      };
      this.keyWaiters.set(norm, finish);
      if (!this.keyLookup(norm)) finish(null);
      setTimeout(() => finish(null), timeoutMs);
    });
  }

  private keyWaiters = new Map<string, (pk: string | null) => void>();
}
