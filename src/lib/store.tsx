// 全局状态与核心业务编排：身份生命周期、联系人、群组、加密发送、粘贴/网络接收
import React, { createContext, useCallback, useContext, useEffect, useRef, useState } from "react";
import { isDemoMode, tauri } from "./db";
import {
  DEFAULT_SETTINGS,
  type AppSettings,
  type Contact,
  type FileTransferState,
  type Group,
  type Identity,
  type Message,
  type PartialMessage,
  type RoomEndpoint,
  type RoomEndpointRuntime,
  type RoomHealthInfo,
  type WipeProtectionStatus,
} from "./types";
import { sha256 as nobleSha256 } from "@noble/hashes/sha2.js";
import * as pgp from "./pgp";
import {
  FILE_CHUNK_SIZE,
  NET_FILE_BLOCK_SIZE,
  buildOfflineCipherFile,
  decryptFileChunk,
  encodeAttachmentMessage,
  encryptFileChunk,
  generateFileId,
  generateFileKey,
  hashSourceStreaming,
  parseFileControlPayload,
  parseOfflineCipherFile,
  readSliceBytes,
  sanitizeFileName,
  sourceByteLength,
  totalChunksForSize,
  type FileChunkPayload,
  type FileManifestPayload,
} from "./fileTransfer";
import {
  FAILED_UNLOCK_COUNT_KEY,
  FAILED_WIPE_LIMIT_KEY,
  WIPE_VERIFIER_KEY,
  createWipeVerifier,
  parseFailedUnlockCount,
  parseFailedWipeLimit,
  parseWipeVerifier,
  verifyWipePassphrase,
} from "./wipeProtection";
import { generateMundaneWorkspaceSeed } from "./decoyTemplates";
import { saveBinaryBlob } from "./platform";
import {
  assemble,
  base64ToBytes,
  bytesToBase64,
  parseBlocks,
  randomMsgId,
  splitMessage,
  splitMessageForNetwork,
  type ParsedBlock,
} from "./envelope";
import {
  b64,
  buildBundle,
  bundlePgpBindingPayload,
  canonicalJson,
  createKeyring,
  findActiveRevocation,
  issueCert,
  issueRevocation,
  keyringFingerprint,
  keyringIdentityAnchor,
  normalizeFpr,
  pqIdentityAnchor,
  protectKeyring,
  rotateKeyring,
  toHex,
  unb64,
  unprotectKeyring,
  verifyBundleIntegrity,
  verifyChain,
  type BundleV2,
  type Cert,
  type PqKeyring,
  type Revocation,
} from "./bundle";
import { aeadDecrypt, aeadEncrypt, randomSeed } from "./pq";
import { openSealV2, sealV2 } from "./seal";
import {
  extractPgpPublicKey,
  identityRevoked,
  inspectKeyMaterial,
  isSealV2,
  makeBundleLookup,
  parseContactBundle,
  parseSeal,
  sealToBytes,
  type BundleLookupEntry,
} from "./km";
import { RelayClient, type RelayStatus, type WebSocketLike } from "./relay";
import { EndpointManager } from "./endpointManager";
import { probeRoomEndpoint, type RoomStateEvent } from "./roomClient";
import { normalizeRoomHttpUrl, stableGroupIdForRoomUrl } from "./roomInvite";

export interface Toast {
  id: number;
  text: string;
  kind: "info" | "success" | "error";
}

export interface ReceiveProgress {
  msgId: string;
  have: number;
  total: number;
  missing: number[];
  corrupt: number[];
}

export interface ReceiveReport {
  addedCount: number;
  duplicates: number;
  noBlocks: boolean;
  progress: ReceiveProgress[];
  errors: string[];
}

export type View =
  | { type: "chat"; contactId: number; endpointId?: string }
  | { type: "group"; groupId: string }
  | { type: "room"; endpointId: string }
  | { type: "unknown" }
  | { type: "settings" }
  | null;

const UNKNOWN_KEY = "unknown";
const ACK_TIMEOUT_MS = 15_000;
const DEFAULT_NET_LIMITS = {
  maxBlocks: 512,
  maxBlockBytes: 16384,
  maxBodyBytes: 2 * 1024 * 1024,
  syncMaxBytes: 1_500_000,
};

export interface RemoveRoomOptions {
  leaveServer?: boolean;
  deleteHistory?: boolean;
}

interface PendingAck {
  key: string;
  id: number;
  timer: ReturnType<typeof setTimeout>;
}

interface StoreValue {
  ready: boolean;
  demoMode: boolean;
  identity: Identity | null;
  unlocked: boolean;
  contacts: Contact[];
  groups: Group[];
  /** key: contactId 字符串 / "unknown" / 群 ID */
  messages: Record<string, Message[]>;
  partials: PartialMessage[];
  settings: AppSettings;
  view: View;
  toasts: Toast[];

  relayUrl: string;
  relayStatus: RelayStatus;
  relayServerName: string;
  onlineFprs: string[];

  /* Serverless 单房间端点（Cloudflare Workers / Vercel，一部署一房间） */
  roomEndpoints: RoomEndpoint[];
  roomRuntimes: Record<string, RoomEndpointRuntime>;
  probeRoom: (url: string) => Promise<RoomHealthInfo>;
  joinRoomEndpoint: (opts: { url: string; secret?: string; alias?: string; expectedPeerFpr?: string }) => Promise<RoomEndpoint>;
  removeRoomEndpoint: (endpointId: string, opts?: boolean | RemoveRoomOptions) => Promise<void>;
  reconnectRoomEndpoint: (endpointId: string) => void;
  endpointForContact: (contactId: number, preferredEndpointId?: string) => RoomEndpoint | undefined;
  endpointsForContact: (contactId: number) => RoomEndpoint[];
  endpointForGroup: (groupId: string) => RoomEndpoint | undefined;

  /* 密钥管理 v2（抗量子） */
  pqFpr: string | null;
  pqAnchor: string | null;
  myOrg: { org: string; role: string } | null;
  rotateKeys: () => Promise<void>;
  selfRevoke: (reason: string) => Promise<void>;
  revokeContact: (contactId: number, reason: string) => Promise<void>;
  createOrg: (name: string) => Promise<void>;
  issueCertTo: (contactId: number, role: "admin" | "member") => Promise<void>;
  contactSecurity: (contactId: number) => {
    pqFpr: string | null;
    pqAnchor: string | null;
    legacy: boolean;
    chain: { ok: boolean; role: string | null; org: string | null; reason?: string } | null;
    revoked: { by: string; reason: string } | null;
  };

  /* 完整加密身份备份（含 PGP 私钥 + PQ 密钥环 + 组织证书 + 吊销记录） */
  exportFullBackup: (backupPassphrase: string) => Promise<string>;
  importFullBackup: (backupJson: string, backupPassphrase: string) => Promise<void>;

  setView: (v: View | ((prev: View) => View)) => void;
  toast: (text: string, kind?: Toast["kind"]) => void;
  refresh: () => Promise<void>;

  createIdentity: (opts: {
    name: string;
    email: string;
    passphrase: string;
    curve: pgp.CurveId;
    wipePassphrase?: string;
    failedWipeLimit?: number;
  }) => Promise<void>;
  importIdentityFlow: (armored: string, passphrase: string) => Promise<void>;
  unlock: (passphrase: string) => Promise<void>;
  lock: () => void;
  changePass: (oldPass: string, newPass: string) => Promise<void>;

  /* 锁定与数据保护（抹除口令 + 连续输错自动抹除） */
  wipeProtection: WipeProtectionStatus;
  setWipePassphrase: (mainPassphrase: string, newWipePassphrase: string) => Promise<void>;
  clearWipePassphrase: (mainPassphrase: string) => Promise<void>;
  setFailedWipeLimit: (mainPassphrase: string, limit: number) => Promise<void>;

  /* 无限大小分片端到端加密文件/图片传输（PigeonFile v1） */
  fileTransfers: Record<string, FileTransferState>;
  sendFile: (
    target: { contact?: Contact; group?: Group; preferredEndpointId?: string },
    file: File | { name: string; type?: string; data: Blob | Uint8Array },
    opts?: { caption?: string; autoDownloadOffline?: boolean },
  ) => Promise<{ fileId: string; offlineBlob?: Blob; offlineFileName?: string }>;
  cancelFileTransfer: (fileId: string) => void;
  importOfflineEncryptedFile: (rawOrFile: File | string, contextContactId: number | null) => Promise<void>;

  addContactFromKey: (
    armored: string,
    name?: string,
    opts?: { expectedFpr?: string; requirePgpSig?: boolean },
  ) => Promise<Contact>;
  addContactByFingerprint: (fpr: string) => Promise<Contact>;
  renameContact: (id: number, name: string) => Promise<void>;
  setContactVerified: (id: number, verified: boolean) => Promise<void>;
  deleteContact: (id: number) => Promise<void>;

  sendMessage: (contact: Contact, text: string, preferredEndpointId?: string) => Promise<void>;
  sendGroupMessage: (group: Group, text: string) => Promise<void>;
  retryMessage: (msg: Message) => Promise<void>;
  receivePaste: (text: string, contextContactId: number | null) => Promise<ReceiveReport>;
  clearPartial: (msgId: string) => Promise<void>;

  connectRelay: (url: string) => void;
  disconnectRelay: () => void;
  isOnline: (fpr: string | null | undefined) => boolean;
  createGroup: (name: string, contactIds: number[]) => Promise<void>;
  addGroupMember: (groupId: string, contactId: number) => Promise<void>;
  leaveGroup: (groupId: string, opts?: RemoveRoomOptions) => Promise<void>;

  setSetting: (key: keyof AppSettings, value: number | string | boolean) => Promise<void>;
  wipeData: () => Promise<void>;
}

const StoreCtx = createContext<StoreValue | null>(null);

export function useStore(): StoreValue {
  const v = useContext(StoreCtx);
  if (!v) throw new Error("Store 未初始化");
  return v;
}

const RELAY_TOKEN_PREFIX = "pigeon-relay-token:";
const ROOM_TOKEN_PREFIX = "pigeon-room-token:";
const tokenKey = (url: string, fpr: string) => `${RELAY_TOKEN_PREFIX}${url}:${fpr}`;
const roomTokenKey = (url: string, fpr: string) => `${ROOM_TOKEN_PREFIX}${url}:${fpr}`;

function clearAllStoredTokens(): void {
  try {
    if (typeof localStorage === "undefined") return;
    const toRemove: string[] = [];
    for (let i = 0; i < localStorage.length; i++) {
      const k = localStorage.key(i);
      if (k && (k.startsWith(RELAY_TOKEN_PREFIX) || k.startsWith(ROOM_TOKEN_PREFIX))) {
        toRemove.push(k);
      }
    }
    for (const k of toRemove) localStorage.removeItem(k);
  } catch {
    // 忽略无 localStorage 环境
  }
}

async function deriveBackupKey(passphrase: string, salt: Uint8Array, iters = 310_000): Promise<Uint8Array> {
  const raw = new TextEncoder().encode(passphrase);
  const km = await crypto.subtle.importKey("raw", raw as unknown as ArrayBuffer, "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt: salt as unknown as ArrayBuffer, iterations: iters },
    km,
    256,
  );
  return new Uint8Array(bits);
}

function roomContextId(ep: Pick<RoomEndpoint, "url">): string {
  return `room:${normalizeRoomHttpUrl(ep.url).toLowerCase()}`;
}

export interface StoreProviderProps {
  children: React.ReactNode;
  roomFetch?: typeof fetch;
  roomSocketFactory?: (url: string) => WebSocketLike;
}

export function StoreProvider({ children, roomFetch, roomSocketFactory }: StoreProviderProps) {
  const demoMode = isDemoMode();
  const [ready, setReady] = useState(false);
  const [identity, setIdentity] = useState<Identity | null>(null);
  const [unlocked, setUnlocked] = useState(false);
  const [contacts, setContacts] = useState<Contact[]>([]);
  const [groups, setGroups] = useState<Group[]>([]);
  const [messages, setMessages] = useState<Record<string, Message[]>>({});
  const [partials, setPartials] = useState<PartialMessage[]>([]);
  const [settings, setSettingsState] = useState<AppSettings>(DEFAULT_SETTINGS);
  const [view, setView] = useState<View>(null);
  const [toasts, setToasts] = useState<Toast[]>([]);

  const [relayUrl, setRelayUrl] = useState("");
  const [relayStatus, setRelayStatus] = useState<RelayStatus>("disconnected");
  const [relayServerName, setRelayServerName] = useState("");
  const [onlineFprs, setOnlineFprs] = useState<string[]>([]);

  const [roomEndpoints, setRoomEndpoints] = useState<RoomEndpoint[]>([]);
  const [roomRuntimes, setRoomRuntimes] = useState<Record<string, RoomEndpointRuntime>>({});
  const [wipeProtection, setWipeProtection] = useState<WipeProtectionStatus>({
    hasWipePassphrase: false,
    failedWipeLimit: 0,
    failedUnlockCount: 0,
  });
  const [fileTransfers, setFileTransfers] = useState<Record<string, FileTransferState>>({});

  const toastSeq = useRef(0);
  const relayClientRef = useRef<RelayClient | null>(null);
  const endpointManagerRef = useRef<EndpointManager | null>(null);
  const sentAcksRef = useRef<Map<string, PendingAck>>(new Map());
  const packetAckWaitersRef = useRef<
    Map<
      string,
      {
        resolve: (status: Message["status"]) => void;
        reject: (err: Error) => void;
        timer: ReturnType<typeof setTimeout>;
      }
    >
  >(new Map());
  const presenceTimerRef = useRef<ReturnType<typeof setInterval> | null>(null);
  const startupTimersRef = useRef<Array<ReturnType<typeof setTimeout>>>([]);
  const pqRef = useRef<PqKeyring | null>(null);
  const bundlePgpSigRef = useRef<{ cacheKey: string; sig: string } | null>(null);
  const sessionPassRef = useRef<string>("");
  const wipeVerifierRawRef = useRef<string | null>(null);
  const wipeProtectionRef = useRef<WipeProtectionStatus>({
    hasWipePassphrase: false,
    failedWipeLimit: 0,
    failedUnlockCount: 0,
  });
  wipeProtectionRef.current = wipeProtection;
  const fileAbortersRef = useRef<Map<string, AbortController>>(new Map());
  const processedControlIdsRef = useRef<Set<string>>(new Set());
  const incomingFilesRef = useRef<
    Map<
      string,
      {
        manifest: FileManifestPayload;
        senderFpr: string;
        receivedIndices: Set<number>;
        msgId: number;
        msgKey: string;
        finalizing?: boolean;
      }
    >
  >(new Map());
  const incomingOutOfOrderRef = useRef<Map<string, FileChunkPayload[]>>(new Map());
  const pendingAddsRef = useRef<Map<string, Promise<Contact>>>(new Map());
  const [myCerts, setMyCerts] = useState<Cert[]>([]);
  const [myRevocations, setMyRevocations] = useState<Revocation[]>([]);
  const myCertsRef = useRef<Cert[]>([]);
  const myRevocationsRef = useRef<Revocation[]>([]);
  myCertsRef.current = myCerts;
  myRevocationsRef.current = myRevocations;

  const identityRef = useRef<Identity | null>(null);
  const contactsRef = useRef<Contact[]>([]);
  const groupsRef = useRef<Group[]>([]);
  const messagesRef = useRef<Record<string, Message[]>>({});
  const relayUrlRef = useRef("");
  const roomEndpointsRef = useRef<RoomEndpoint[]>([]);
  const roomRuntimesRef = useRef<Record<string, RoomEndpointRuntime>>({});
  identityRef.current = identity;
  contactsRef.current = contacts;
  groupsRef.current = groups;
  messagesRef.current = messages;
  relayUrlRef.current = relayUrl;
  roomEndpointsRef.current = roomEndpoints;
  roomRuntimesRef.current = roomRuntimes;

  const toast = useCallback((text: string, kind: Toast["kind"] = "info") => {
    const id = ++toastSeq.current;
    setToasts((t) => [...t, { id, text, kind }]);
    window.setTimeout(() => setToasts((t) => t.filter((x) => x.id !== id)), 3600);
  }, []);

  const clearPendingAcks = useCallback(() => {
    for (const p of sentAcksRef.current.values()) {
      clearTimeout(p.timer);
    }
    sentAcksRef.current.clear();
    for (const w of packetAckWaitersRef.current.values()) {
      clearTimeout(w.timer);
      w.reject(new Error("连接已断开或锁定"));
    }
    packetAckWaitersRef.current.clear();
  }, []);

  const clearStartupTimers = useCallback(() => {
    for (const t of startupTimersRef.current) clearTimeout(t);
    startupTimersRef.current = [];
  }, []);

  const setMessageStatusLocal = useCallback((key: string, id: number, status: Message["status"]) => {
    void tauri.messageSetStatus(id, status);
    setMessages((m) => ({
      ...m,
      [key]: (m[key] ?? []).map((x) => (x.id === id ? { ...x, status } : x)),
    }));
  }, []);

  const registerPendingAck = useCallback(
    (msgId: string, key: string, id: number) => {
      const prev = sentAcksRef.current.get(msgId);
      if (prev) clearTimeout(prev.timer);
      const timer = setTimeout(() => {
        const cur = sentAcksRef.current.get(msgId);
        if (!cur || cur.id !== id) return;
        sentAcksRef.current.delete(msgId);
        setMessageStatusLocal(key, id, "failed");
        toast("消息发送确认超时，可在消息气泡上点击重试或复制密文块", "error");
      }, ACK_TIMEOUT_MS);
      sentAcksRef.current.set(msgId, { key, id, timer });
    },
    [setMessageStatusLocal, toast],
  );

  const settlePendingAck = useCallback(
    (msgId: string, status: Message["status"]) => {
      const waiter = packetAckWaitersRef.current.get(msgId);
      if (waiter) {
        clearTimeout(waiter.timer);
        packetAckWaitersRef.current.delete(msgId);
        if (status === "failed") {
          waiter.reject(new Error("服务端拒绝或投递失败（可能是离线队列已满或网络中断）"));
        } else {
          waiter.resolve(status);
        }
      }
      const target = sentAcksRef.current.get(msgId);
      if (!target) return;
      clearTimeout(target.timer);
      sentAcksRef.current.delete(msgId);
      setMessageStatusLocal(target.key, target.id, status);
    },
    [setMessageStatusLocal],
  );

  const loadMessagesFor = useCallback(async (cs: Contact[], gs: Group[]): Promise<Record<string, Message[]>> => {
    const out: Record<string, Message[]> = {};
    for (const c of cs) out[String(c.id)] = await tauri.messagesList(c.id);
    for (const g of gs) out[g.id] = await tauri.messagesListByGroup(g.id);
    out[UNKNOWN_KEY] = await tauri.messagesList(null);
    return out;
  }, []);

  const refresh = useCallback(async () => {
    const cs = await tauri.contactsList();
    const gs = await tauri.groupsList();
    setContacts(cs);
    setGroups(gs);
    setMessages(await loadMessagesFor(cs, gs));
    setPartials(await tauri.partialList());
  }, [loadMessagesFor]);

  const refreshPresence = useCallback((extraFprs?: string[]) => {
    const fprs = new Set<string>();
    for (const c of contactsRef.current) if (c.fingerprint) fprs.add(c.fingerprint);
    for (const g of groupsRef.current) for (const m of g.members) fprs.add(m);
    for (const f of extraFprs ?? []) if (f) fprs.add(f);
    relayClientRef.current?.presence([...fprs]);
  }, []);

  // ---------- 密钥管理 v2（PGP↔PQ 双向交叉签名 / 滚动 / 授权证书链与吊销） ----------

  const ensureMyBundlePgpSig = useCallback(async (id: Identity, kr: PqKeyring): Promise<string> => {
    const normFpr = normalizeFpr(id.fingerprint);
    const gen = kr.gen ?? 1;
    const cacheKey = `${normFpr}:${kr.edPk}:${kr.mldsaPk}:${kr.kem.pk}:${kr.kem.xPk}:${gen}`;
    if (bundlePgpSigRef.current?.cacheKey === cacheKey) {
      return bundlePgpSigRef.current.sig;
    }
    const payload = bundlePgpBindingPayload({
      v: 2,
      pgpFpr: normFpr,
      edPk: kr.edPk,
      mldsaPk: kr.mldsaPk,
      kemPk: kr.kem.pk,
      xPk: kr.kem.xPk,
      gen,
    });
    const sig = await pgp.signDetachedB64(payload);
    bundlePgpSigRef.current = { cacheKey, sig };
    return sig;
  }, []);

  const buildMyBundle = useCallback((): BundleV2 => {
    if (!pqRef.current || !identityRef.current) throw new Error("PQ 密钥未就绪");
    const id = identityRef.current;
    const kr = pqRef.current;
    const normFpr = normalizeFpr(id.fingerprint);
    const gen = kr.gen ?? 1;
    const cacheKey = `${normFpr}:${kr.edPk}:${kr.mldsaPk}:${kr.kem.pk}:${kr.kem.xPk}:${gen}`;
    const pgpSig = bundlePgpSigRef.current?.cacheKey === cacheKey ? bundlePgpSigRef.current.sig : undefined;
    return buildBundle({
      pgpPublic: id.publicKey,
      pgpFpr: normFpr,
      pgpSig,
      gen,
      keyring: kr,
      certs: myCertsRef.current,
      revocations: myRevocationsRef.current,
    });
  }, []);

  const buildKnownEntriesAndCerts = useCallback((): {
    entries: BundleLookupEntry[];
    certs: Cert[];
    revocations: Revocation[];
  } => {
    const entries: BundleLookupEntry[] = [];
    const certs: Cert[] = [...myCertsRef.current];
    const revocations: Revocation[] = [...myRevocationsRef.current];

    if (identityRef.current && pqRef.current) {
      try {
        const myBundle = buildMyBundle();
        entries.push({ fpr: normalizeFpr(identityRef.current.fingerprint), bundle: myBundle });
      } catch {
        // 忽略
      }
    }
    for (const c of contactsRef.current) {
      const b = parseContactBundle(c);
      if (b) {
        entries.push({ fpr: normalizeFpr(c.fingerprint), bundle: b });
        if (b.certs?.length) certs.push(...b.certs);
        if (b.revocations?.length) revocations.push(...b.revocations);
      }
    }
    return { entries, certs, revocations };
  }, [buildMyBundle]);

  const myOrgInfo = useCallback((): { ok: boolean; org?: string; role?: Cert["role"]; rootFpr?: string; reason?: string } => {
    if (!identityRef.current) return { ok: false, reason: "无身份" };
    const myFpr = normalizeFpr(identityRef.current.fingerprint);
    const { entries, certs } = buildKnownEntriesAndCerts();
    const lookup = makeBundleLookup(entries);
    const result = verifyChain(certs, myFpr, lookup);
    if (!result.ok) return { ok: false, reason: result.reason };
    return {
      ok: true,
      org: result.org ?? undefined,
      role: result.role ?? undefined,
      rootFpr: result.rootFpr ?? undefined,
    };
  }, [buildKnownEntriesAndCerts]);

  const contactSecurity = useCallback(
    (contactId: number) => {
      const contact = contactsRef.current.find((c) => c.id === contactId);
      const bundle = contact ? parseContactBundle(contact) : null;
      if (!contact || !bundle) {
        return { pqFpr: null, pqAnchor: null, legacy: true, chain: null, revoked: null };
      }
      const { entries, certs, revocations } = buildKnownEntriesAndCerts();
      const lookup = makeBundleLookup(entries);
      const normContactFpr = normalizeFpr(contact.fingerprint);
      const chain = verifyChain(certs, normContactFpr, lookup);
      const revHit = findActiveRevocation(revocations, normContactFpr, lookup, { certs });
      return {
        pqFpr: bundle.pqFpr,
        pqAnchor: pqIdentityAnchor(bundle),
        legacy: false,
        chain,
        revoked: revHit ? { by: revHit.by, reason: revHit.reason } : null,
      };
    },
    [buildKnownEntriesAndCerts],
  );

  const persistPqKeys = useCallback(async (identityOverride?: Identity) => {
    const id = identityOverride ?? identityRef.current;
    if (!id || !pqRef.current) return;
    const pqKeys = await protectKeyring(pqRef.current, sessionPassRef.current);
    const saved = await tauri.identitySave({ ...id, pqKeys });
    identityRef.current = saved;
    setIdentity(saved);
  }, []);

  /** 处理 PigeonSeal v2 消息：严格验双签、发送者一致性、上下文防跨房间重放、sbHash 与授权吊销/证书 */
  const openSealV2Message = useCallback(
    async (
      binary: Uint8Array,
      opts: {
        senderFpr?: string | null;
        groupId?: string | null;
        roomId?: string | null;
        expectedMsgId?: string;
        requireContext?: boolean;
      },
    ): Promise<{
      text: string;
      contact: Contact | null;
      signatureOk: boolean;
      verifiedSenderFpr: string | null;
      signedMsgId: string | null;
    }> => {
      const seal = parseSeal(binary);
      const normSealFrom = normalizeFpr(seal.from);
      if (opts.senderFpr && normalizeFpr(opts.senderFpr) !== normSealFrom) {
        throw new Error("安全校验失败：内层签名发送者与传输层声明发送者不一致");
      }
      if (opts.groupId) {
        const g = groupsRef.current.find((x) => x.id === opts.groupId);
        if (g && !g.members.some((m) => normalizeFpr(m) === normSealFrom)) {
          throw new Error("安全校验失败：发送者不在该群聊成员名单内");
        }
      }

      const fromContact = contactsRef.current.find((c) => normalizeFpr(c.fingerprint) === normSealFrom);
      const me = { fpr: normalizeFpr(identityRef.current!.fingerprint), keyring: pqRef.current! };

      if (!fromContact) {
        throw new Error(`未找到发送者 ${normSealFrom.slice(0, 8)} 的可信联系人公钥`);
      }
      const bundle = parseContactBundle(fromContact);
      if (!bundle) {
        throw new Error(`发送者 ${fromContact.name} 尚无有效的 v2 抗量子密钥束`);
      }

      // 密钥变更检测：若头部携带不同身份锚，告警且不接受滚动
      if (seal.sb && (seal.sb.mldsaPk !== bundle.mldsaPk || seal.sb.edPk !== bundle.edPk)) {
        toast("警告：该联系人的抗量子长期身份密钥与本地记录不符，已拒绝自动更新，请当面核验安全码！", "error");
      }

      const r = openSealV2(
        seal,
        me,
        { edPk: bundle.edPk, mldsaPk: bundle.mldsaPk },
        {
          expectedFrom: opts.senderFpr ? normalizeFpr(opts.senderFpr) : normSealFrom,
          expectedRoomId: opts.requireContext && opts.roomId ? opts.roomId : undefined,
          expectedMsgId: opts.requireContext && opts.expectedMsgId ? opts.expectedMsgId : undefined,
          currentSenderBundleGen: bundle.gen ?? 1,
        },
      );

      if (!r.sigOk) {
        throw new Error("消息双签名验证失败（可能被篡改或伪造）");
      }
      if (!r.contextOk) {
        throw new Error("消息认证上下文不匹配（疑似跨房间重放或收件范围被改写）");
      }

      // 严格仅在 sigOk && contextOk && sbAuthentic 全部成立后才处理 sb 带来的状态副作用（P0-4）
      if (r.sbAuthentic && seal.sb) {
        const sb = seal.sb;
        // 1. 封装钥滚动传播（仍校验 PGP↔PQ 双向签名 + 代次单调 + 身份锚一致）
        if (r.bundleUpdated) {
          const check = await verifyBundleIntegrity(sb, {
            expectedFpr: normSealFrom,
            requirePgpSig: Boolean(bundle.pgpSig),
          });
          if (check.ok) {
            const updatedKey = JSON.stringify(sb);
            if (updatedKey !== fromContact.publicKey) {
              const updated = await tauri.contactUpdate({ ...fromContact, publicKey: updatedKey });
              contactsRef.current = contactsRef.current.map((x) => (x.id === fromContact.id ? updated : x));
              setContacts(contactsRef.current);
              toast("联系人封装钥已安全滚动（身份锚未变，已自动接受）", "info");
            }
          }
        }

        // 2. 组织证书送达：严格验证整条证书链与签发者权限后再合入
        if (sb.certs?.length) {
          const myFpr = normalizeFpr(identityRef.current!.fingerprint);
          const { entries, certs: knownCerts } = buildKnownEntriesAndCerts();
          const lookup = makeBundleLookup([...entries, { fpr: normSealFrom, bundle: sb }]);
          const mergedPool = [...knownCerts, ...sb.certs];
          const myExistingOrg = myOrgInfo();
          const trustedRoots = myExistingOrg.ok && myExistingOrg.rootFpr ? new Set([myExistingOrg.rootFpr]) : undefined;
          const chainCheck = verifyChain(mergedPool, myFpr, lookup, Date.now(), trustedRoots ? { trustedRoots } : undefined);
          if (chainCheck.ok) {
            const knownSet = new Set(myCertsRef.current.map((c) => canonicalJson(c)));
            const fresh = sb.certs.filter((c) => !knownSet.has(canonicalJson(c)));
            if (fresh.length) {
              const nextCerts = [...myCertsRef.current, ...fresh];
              myCertsRef.current = nextCerts;
              setMyCerts(nextCerts);
              await tauri.settingsSet("myCerts", JSON.stringify(nextCerts));
              toast(`收到已验证的组织证书：${chainCheck.org} · ${chainCheck.role}`, "success");
            }
          }
        }

        // 3. 吊销声明送达：严格校验签名 + 签发者同组织上级权限（或本人自吊销），未授权声明零写入（P0-4）
        if (sb.revocations?.length) {
          const myFpr = normalizeFpr(identityRef.current!.fingerprint);
          const currentIdentity = identityRef.current;
          if (currentIdentity && !currentIdentity.revokedAt) {
            const { entries, certs: knownCerts } = buildKnownEntriesAndCerts();
            const lookup = makeBundleLookup([...entries, { fpr: normSealFrom, bundle: sb }]);
            const myExistingOrg = myOrgInfo();
            const trustedRoots = myExistingOrg.ok && myExistingOrg.rootFpr ? new Set([myExistingOrg.rootFpr]) : undefined;
            const validSelfRev = findActiveRevocation(sb.revocations, myFpr, lookup, {
              certs: knownCerts,
              trustedRoots,
            });
            if (validSelfRev) {
              const saved = await tauri.identitySave({ ...currentIdentity, revokedAt: Date.now() });
              identityRef.current = saved;
              setIdentity(saved);
              toast(`收到来自已授权上级的有效吊销声明（原因：${validSelfRev.reason || "未注明"}），发送已禁用`, "error");
            }
          }
        }
      }

      return {
        text: r.text,
        contact: fromContact,
        signatureOk: true,
        verifiedSenderFpr: normSealFrom,
        signedMsgId: r.ctx?.msgId ?? null,
      };
    },
    [buildKnownEntriesAndCerts, myOrgInfo, toast],
  );

  // ---------- 联系人 ----------

  const addContactFromKey = useCallback(
    async (material: string, name?: string, opts?: { expectedFpr?: string; requirePgpSig?: boolean }) => {
      const inspection = inspectKeyMaterial(material);
      if (inspection.kind === "empty") throw new Error("请提供联系人公钥或密钥束");
      if (inspection.kind === "invalid") throw new Error(inspection.reason);

      let fingerprint: string;
      let storedKey: string;
      let displayName: string;

      if (inspection.kind === "bundle-v2") {
        const res = await verifyBundleIntegrity(inspection.bundle, {
          expectedFpr: opts?.expectedFpr,
          requirePgpSig: opts?.requirePgpSig ?? true,
        });
        if (!res.ok || !res.pgpFpr) {
          throw new Error(res.reason ?? "密钥束完整性校验失败");
        }
        const info = await pgp.inspectPublicKey(inspection.bundle.pgp);
        fingerprint = res.pgpFpr;
        storedKey = material.trim();
        displayName = info.name || info.keyId;
      } else {
        const info = await pgp.inspectPublicKey(inspection.pgpArmor);
        const normFpr = normalizeFpr(info.fingerprint);
        if (opts?.expectedFpr && normalizeFpr(opts.expectedFpr) !== normFpr) {
          throw new Error("公钥派生指纹与预期指纹不匹配");
        }
        fingerprint = normFpr;
        storedKey = inspection.pgpArmor;
        displayName = info.name || info.keyId;
      }

      const pending = pendingAddsRef.current.get(fingerprint);
      if (pending) return pending;
      const promise = (async () => {
        const fresh = await tauri.contactsList();
        const dup = fresh.find((c) => normalizeFpr(c.fingerprint) === fingerprint);
        if (dup) {
          contactsRef.current = fresh;
          setContacts(fresh);
          return dup;
        }
        const contact = await tauri.contactAdd({
          name: name?.trim() || displayName,
          publicKey: storedKey,
          fingerprint,
          verified: false,
          createdAt: Date.now(),
        });
        contactsRef.current = [...contactsRef.current, contact];
        setContacts(contactsRef.current);
        setMessages((m) => ({ ...m, [String(contact.id)]: m[String(contact.id)] ?? [] }));
        toast(`已添加联系人「${contact.name}」`, "success");
        refreshPresence();
        return contact;
      })();
      pendingAddsRef.current.set(fingerprint, promise);
      try {
        return await promise;
      } finally {
        pendingAddsRef.current.delete(fingerprint);
      }
    },
    [toast, refreshPresence],
  );

  const handleKeyLookupResult = useCallback(
    async (fpr: string, publicKey: string | null) => {
      if (!publicKey) return;
      const norm = normalizeFpr(fpr);
      if (contactsRef.current.some((c) => normalizeFpr(c.fingerprint) === norm)) return;
      try {
        const contact = await addContactFromKey(publicKey, undefined, { expectedFpr: norm, requirePgpSig: false });
        refreshPresence([contact.fingerprint ?? ""]);
      } catch {
        /* 拒绝无效或指纹不匹配的服务器公钥 */
      }
    },
    [addContactFromKey, refreshPresence],
  );

  const handleGroupState = useCallback(
    async (g: { groupId: string; name: string; creator: string; members: string[] }) => {
      const myFpr = normalizeFpr(identityRef.current?.fingerprint);
      if (!myFpr) return;
      const normMembers = g.members.map((m) => normalizeFpr(m));
      if (!normMembers.includes(myFpr)) {
        await tauri.groupDelete(g.groupId);
        groupsRef.current = groupsRef.current.filter((x) => x.id !== g.groupId);
        setGroups(groupsRef.current);
        setMessages((m) => {
          const { [g.groupId]: _removed, ...rest } = m;
          return rest;
        });
        setView((v) => (v && v.type === "group" && v.groupId === g.groupId ? null : v));
        toast(`已退出群组「${g.name}」`, "info");
        return;
      }
      const existing = groupsRef.current.find((x) => x.id === g.groupId);
      const saved = await tauri.groupUpsert({
        id: g.groupId,
        name: g.name,
        creator: normalizeFpr(g.creator),
        members: normMembers,
        createdAt: existing?.createdAt ?? Date.now(),
      });
      groupsRef.current = [...groupsRef.current.filter((x) => x.id !== g.groupId), saved];
      setGroups(groupsRef.current);
      if (!existing) {
        setMessages((m) => ({ ...m, [g.groupId]: [] }));
        toast(`已加入群组「${g.name}」`, "success");
      }
      for (const fpr of normMembers) {
        if (fpr !== myFpr && !contactsRef.current.some((c) => normalizeFpr(c.fingerprint) === fpr)) {
          relayClientRef.current?.keyLookup(fpr);
        }
      }
    },
    [toast],
  );

  // ---------- 接收与严格验签管线 ----------

  const updateFileTransfer = useCallback((fileId: string, patch: Partial<FileTransferState> & { initial?: FileTransferState }) => {
    setFileTransfers((prev) => {
      const cur = prev[fileId] ?? patch.initial;
      if (!cur) return prev;
      const { initial: _drop, ...rest } = patch;
      return { ...prev, [fileId]: { ...cur, ...rest } };
    });
  }, []);

  const verifyAssembledFileSha = useCallback(async (fileId: string, expectedSha: string): Promise<boolean> => {
    const info = await tauri.attachmentInfo(fileId);
    if (!info.exists) return false;
    const hasher = nobleSha256.create();
    let offset = 0;
    while (offset < info.size) {
      const res = await tauri.attachmentReadChunk(fileId, offset, 512 * 1024);
      const bytes = res.dataB64 ? unb64(res.dataB64) : new Uint8Array(0);
      if (bytes.byteLength > 0) hasher.update(bytes);
      offset += bytes.byteLength;
      if (res.eof || bytes.byteLength === 0) break;
    }
    return toHex(hasher.digest()) === expectedSha.toLowerCase();
  }, []);

  const processIncomingFileChunk = useCallback(
    async (
      state: {
        manifest: FileManifestPayload;
        senderFpr: string;
        receivedIndices: Set<number>;
        msgId: number;
        msgKey: string;
        finalizing?: boolean;
      },
      chunk: FileChunkPayload,
    ) => {
      const { manifest } = state;
      if (chunk.totalChunks !== manifest.totalChunks || chunk.idx < 0 || chunk.idx >= manifest.totalChunks) {
        throw new Error("文件分片索引与清单不匹配");
      }
      if (state.receivedIndices.has(chunk.idx)) return;
      const plain = decryptFileChunk({
        fileKey: unb64(manifest.fileKeyB64),
        fileId: manifest.fileId,
        idx: chunk.idx,
        totalChunks: manifest.totalChunks,
        fileSha256: manifest.sha256,
        nonceB64: chunk.nonceB64,
        ctB64: chunk.ctB64,
      });
      await tauri.attachmentPutChunk(manifest.fileId, chunk.idx, bytesToBase64(plain));
      state.receivedIndices.add(chunk.idx);
      const doneCount = state.receivedIndices.size;

      updateFileTransfer(manifest.fileId, {
        completedChunks: doneCount,
        status: doneCount >= manifest.totalChunks ? "receiving" : "receiving",
      });

      if (doneCount >= manifest.totalChunks && !state.finalizing) {
        state.finalizing = true;
        try {
          await tauri.attachmentAssemble(manifest.fileId, manifest.totalChunks);
          const shaOk = await verifyAssembledFileSha(manifest.fileId, manifest.sha256);
          if (!shaOk) {
            await tauri.attachmentDelete(manifest.fileId).catch(() => {});
            updateFileTransfer(manifest.fileId, { status: "error", error: "文件完整性校验失败（SHA-256 不一致）" });
            throw new Error("文件完整性校验失败（SHA-256 不一致）");
          }
          incomingFilesRef.current.delete(manifest.fileId);
          updateFileTransfer(manifest.fileId, {
            completedChunks: manifest.totalChunks,
            status: "ready",
            error: null,
          });
        } catch (err) {
          state.finalizing = false;
          throw err;
        }
      }
    },
    [updateFileTransfer, verifyAssembledFileSha],
  );

  const receivePasteInternal = useCallback(
    async (
      text: string,
      contextContactId: number | null,
      opts: {
        senderFpr?: string;
        groupId?: string | null;
        roomId?: string | null;
        requireContext?: boolean;
      } = {},
    ): Promise<ReceiveReport> => {
      const report: ReceiveReport = { addedCount: 0, duplicates: 0, noBlocks: false, progress: [], errors: [] };
      const { blocks } = parseBlocks(text);
      if (blocks.length === 0) {
        report.noBlocks = true;
        return report;
      }
      const groupIds = new Map<string, string>();
      const groupsById = new Map(groupsRef.current.map((g) => [g.id, g]));
      const senders = new Map<string, string>();

      for (const b of blocks) {
        if (b.msgId) {
          if (opts.groupId) groupIds.set(b.msgId, opts.groupId);
          if (opts.senderFpr) senders.set(b.msgId, normalizeFpr(opts.senderFpr));
        }
      }

      const groupsMap = new Map<string, ParsedBlock[]>();
      for (const b of blocks) {
        if (!groupsMap.has(b.msgId)) groupsMap.set(b.msgId, []);
        groupsMap.get(b.msgId)!.push(b);
      }

      for (const [msgId, group] of groupsMap) {
        if (processedControlIdsRef.current.has(msgId) || (await tauri.messageExists(msgId))) {
          report.duplicates++;
          continue;
        }
        const groupId = groupIds.get(msgId) ?? null;
        const senderFpr = senders.get(msgId) ?? null;

        const existing = (await tauri.partialList()).find((p) => p.msgId === msgId);
        const received: Record<string, string> = existing ? JSON.parse(existing.received) : {};
        for (const b of group) {
          if (b.ok && b.payload) received[String(b.index)] = bytesToBase64(b.payload);
        }
        const total = Math.max(...group.map((b) => b.total));
        const upserted: PartialMessage = {
          msgId,
          total,
          received: JSON.stringify(received),
          contextContactId,
          createdAt: existing?.createdAt ?? Date.now(),
        };

        const all: ParsedBlock[] = Object.entries(received).map(([idx, b64Str]) => ({
          msgId,
          index: Number(idx),
          total,
          payload: base64ToBytes(b64Str),
          ok: true,
        }));
        const corruptIdx = group.filter((b) => !b.ok).map((b) => b.index);
        const asm = assemble(all);

        if (asm.complete && asm.binary) {
          try {
            let resolved: {
              text: string;
              contact: Contact | null;
              signatureOk: boolean;
              verifiedSenderFpr: string | null;
              signedMsgId: string | null;
            } | null = null;

            if (isSealV2(asm.binary) && pqRef.current && identityRef.current) {
              resolved = await openSealV2Message(asm.binary, {
                senderFpr,
                groupId,
                roomId: opts.roomId ?? null,
                expectedMsgId: msgId,
                requireContext: opts.requireContext,
              });
            } else {
              // 经典 PGP 路径：统一提取经验证的 PGP Armor（P1-11），网络消息严格只用声明发送者公钥验签（P0-3）
              if (senderFpr) {
                const claimedContact = contactsRef.current.find(
                  (c) => normalizeFpr(c.fingerprint) === senderFpr,
                );
                const verifyArmor = claimedContact ? extractPgpPublicKey(claimedContact.publicKey) : null;
                if (!claimedContact || !verifyArmor) {
                  throw new Error(`未找到发送者 ${senderFpr.slice(0, 8)} 的有效 PGP 公钥`);
                }
                const r = await pgp.decryptFrom(asm.binary, verifyArmor);
                if (!r.signatureOk) {
                  throw new Error("PGP 签名与声明发送者不匹配，已隔离异常消息");
                }
                const decoded = pgp.decodePgpContext(r.text);
                if (opts.requireContext) {
                  if (!decoded.ctx) {
                    throw new Error("网络消息缺少签名上下文绑定，已拒绝");
                  }
                  if (normalizeFpr(decoded.ctx.from) !== senderFpr) {
                    throw new Error("PGP 内文发送者与外层声明不一致，已拒绝");
                  }
                  if (opts.roomId && decoded.ctx.roomId !== opts.roomId) {
                    throw new Error("PGP 消息房间上下文不匹配（疑似跨房间重放），已拒绝");
                  }
                  if (decoded.ctx.msgId && decoded.ctx.msgId !== msgId) {
                    throw new Error("PGP 消息 ID 与信封不一致，已拒绝");
                  }
                }
                if (groupId) {
                  const g = groupsById.get(groupId);
                  if (g && !g.members.some((m) => normalizeFpr(m) === senderFpr)) {
                    throw new Error("发送者不在该群聊成员名单内");
                  }
                }
                resolved = {
                  text: decoded.text,
                  contact: claimedContact,
                  signatureOk: true,
                  verifiedSenderFpr: senderFpr,
                  signedMsgId: decoded.ctx?.msgId ?? null,
                };
              } else {
                // 手动离线粘贴（无网络外层声明）：按上下文联系人优先尝试 PGP 公钥
                const withPgp = contactsRef.current
                  .map((c) => ({ c, armor: extractPgpPublicKey(c.publicKey) }))
                  .filter((x): x is { c: Contact; armor: string } => Boolean(x.armor));
                const ordered = [...withPgp].sort((a, b) =>
                  a.c.id === contextContactId ? -1 : b.c.id === contextContactId ? 1 : 0,
                );
                let fallback: { text: string; contact: Contact | null } | null = null;
                for (const { c, armor } of ordered) {
                  try {
                    const r = await pgp.decryptFrom(asm.binary, armor);
                    const decoded = pgp.decodePgpContext(r.text);
                    if (r.signatureOk) {
                      resolved = {
                        text: decoded.text,
                        contact: c,
                        signatureOk: true,
                        verifiedSenderFpr: normalizeFpr(c.fingerprint),
                        signedMsgId: decoded.ctx?.msgId ?? null,
                      };
                      break;
                    }
                    if (!fallback) fallback = { text: decoded.text, contact: c };
                  } catch {
                    /* 不是发给我们的密文 */
                  }
                }
                if (!resolved) {
                  if (fallback) {
                    // 手动粘贴但验签未通过 → 隔离到未识别消息区（不混入正常聊天）
                    resolved = {
                      text: fallback.text,
                      contact: null,
                      signatureOk: false,
                      verifiedSenderFpr: null,
                      signedMsgId: null,
                    };
                  } else {
                    const r = await pgp.decryptFrom(asm.binary, null);
                    const decoded = pgp.decodePgpContext(r.text);
                    resolved = {
                      text: decoded.text,
                      contact: null,
                      signatureOk: false,
                      verifiedSenderFpr: null,
                      signedMsgId: null,
                    };
                  }
                }
              }
            }

            // 稳定去重：除信封 msgId 外，也按签名内稳定 signedMsgId 复检（防改写外层信封 ID 重放）
            const effectiveMsgId = resolved.signedMsgId || msgId;
            if (
              effectiveMsgId !== msgId &&
              (processedControlIdsRef.current.has(effectiveMsgId) || (await tauri.messageExists(effectiveMsgId)))
            ) {
              await tauri.partialDelete(msgId);
              setPartials((ps) => ps.filter((p) => p.msgId !== msgId));
              report.duplicates++;
              continue;
            }

            // PigeonFile v1 端到端加密文件控制帧拦截（仅接受密码学验签通过的消息）
            const fileCtrl = resolved.signatureOk ? parseFileControlPayload(resolved.text) : null;
            if (fileCtrl && resolved.verifiedSenderFpr) {
              const senderNorm = normalizeFpr(resolved.verifiedSenderFpr);
              if (fileCtrl.kind === "pigeon-file-chunk") {
                const state = incomingFilesRef.current.get(fileCtrl.fileId);
                if (state) {
                  if (state.senderFpr !== senderNorm) {
                    throw new Error("文件分片发送者与清单发送者不一致，已拒绝");
                  }
                  await processIncomingFileChunk(state, fileCtrl);
                } else {
                  const bufKey = `${senderNorm}:${fileCtrl.fileId}`;
                  const list = incomingOutOfOrderRef.current.get(bufKey) ?? [];
                  if (list.length < 4096 && !list.some((x) => x.idx === fileCtrl.idx)) {
                    list.push(fileCtrl);
                    incomingOutOfOrderRef.current.set(bufKey, list);
                  }
                }
                processedControlIdsRef.current.add(effectiveMsgId);
                processedControlIdsRef.current.add(msgId);
                await tauri.partialDelete(msgId);
                setPartials((ps) => ps.filter((p) => p.msgId !== msgId));
                report.addedCount++;
                continue;
              }

              if (fileCtrl.kind === "pigeon-file-manifest") {
                const targetGroupId = groupId;
                const targetContactId = !targetGroupId ? (resolved.contact?.id ?? null) : null;
                const descBody = encodeAttachmentMessage({
                  fileId: fileCtrl.fileId,
                  name: fileCtrl.name,
                  mime: fileCtrl.mime,
                  size: fileCtrl.size,
                  sha256: fileCtrl.sha256,
                  totalChunks: fileCtrl.totalChunks,
                  caption: fileCtrl.caption,
                });
                const msg = await tauri.messageAdd({
                  contactId: targetContactId,
                  groupId: targetGroupId,
                  direction: "in",
                  body: descBody,
                  msgId: effectiveMsgId,
                  blocks: [],
                  signatureOk: true,
                  status: "local",
                  senderFpr: senderNorm,
                  createdAt: Date.now(),
                });
                await tauri.partialDelete(msgId);
                setPartials((ps) => ps.filter((p) => p.msgId !== msgId));
                const key = targetGroupId ?? String(targetContactId ?? UNKNOWN_KEY);
                setMessages((m) => ({ ...m, [key]: [...(m[key] ?? []), msg] }));

                const incomingState = {
                  manifest: fileCtrl,
                  senderFpr: senderNorm,
                  receivedIndices: new Set<number>(),
                  msgId: msg.id,
                  msgKey: key,
                };
                incomingFilesRef.current.set(fileCtrl.fileId, incomingState);
                updateFileTransfer(fileCtrl.fileId, {
                  initial: {
                    fileId: fileCtrl.fileId,
                    name: fileCtrl.name,
                    mime: fileCtrl.mime,
                    size: fileCtrl.size,
                    direction: "in",
                    completedChunks: 0,
                    totalChunks: fileCtrl.totalChunks,
                    status: "receiving",
                    error: null,
                  },
                });

                // 刷新先于清单到达的乱序分片
                const bufKey = `${senderNorm}:${fileCtrl.fileId}`;
                const buffered = incomingOutOfOrderRef.current.get(bufKey);
                if (buffered?.length) {
                  incomingOutOfOrderRef.current.delete(bufKey);
                  for (const chunk of buffered) {
                    await processIncomingFileChunk(incomingState, chunk);
                  }
                }
                report.addedCount++;
                setView((v) => {
                  const open =
                    (v?.type === "chat" && !targetGroupId && v.contactId === targetContactId) ||
                    (v?.type === "group" && targetGroupId && v.groupId === targetGroupId);
                  if (!open) {
                    toast(
                      `收到来自「${groupsById.get(targetGroupId ?? "")?.name ?? resolved.contact?.name ?? "联系人"}」的文件：${fileCtrl.name}`,
                      "info",
                    );
                  }
                  return v;
                });
                continue;
              }
            }

            // 未验签消息绝不进入正常私聊/群聊，强制隔离到 UNKNOWN_KEY
            const targetGroupId = resolved.signatureOk ? groupId : null;
            const targetContactId = resolved.signatureOk && !targetGroupId ? (resolved.contact?.id ?? null) : null;
            const msg = await tauri.messageAdd({
              contactId: targetContactId,
              groupId: targetGroupId,
              direction: "in",
              body: resolved.text,
              msgId: effectiveMsgId,
              blocks: [],
              signatureOk: resolved.signatureOk,
              status: "local",
              // 权威归属：仅使用密码学验签后的发送者指纹，绝不盲信网络外层 from（P0-3）
              senderFpr: resolved.verifiedSenderFpr,
              createdAt: Date.now(),
            });
            await tauri.partialDelete(msgId);
            setPartials((ps) => ps.filter((p) => p.msgId !== msgId));
            const key = targetGroupId ?? String(targetContactId ?? UNKNOWN_KEY);
            setMessages((m) => ({ ...m, [key]: [...(m[key] ?? []), msg] }));
            report.addedCount++;

            setView((v) => {
              const open =
                (v?.type === "chat" && !targetGroupId && v.contactId === targetContactId) ||
                (v?.type === "group" && targetGroupId && v.groupId === targetGroupId);
              if (!open) {
                toast(
                  `收到来自「${groupsById.get(targetGroupId ?? "")?.name ?? resolved.contact?.name ?? "未知/待核验发送者"}」的消息`,
                  resolved.signatureOk ? "info" : "error",
                );
              }
              return v;
            });
          } catch (e) {
            report.errors.push(`消息 ${msgId} 校验或解密失败：${e instanceof Error ? e.message : String(e)}`);
          }
        } else {
          await tauri.partialUpsert(upserted);
          setPartials((ps) => [...ps.filter((p) => p.msgId !== msgId), upserted]);
          report.progress.push({
            msgId,
            have: Object.keys(received).length,
            total,
            missing: asm.missing,
            corrupt: corruptIdx.filter((i) => !received[String(i)]).sort((a, b) => a - b),
          });
        }
      }
      return report;
    },
    [openSealV2Message, processIncomingFileChunk, toast, updateFileTransfer],
  );

  const receivePaste = useCallback(
    (text: string, contextContactId: number | null) => receivePasteInternal(text, contextContactId),
    [receivePasteInternal],
  );

  const handleNetworkMessage = useCallback(
    async (from: string, groupId: string | null, _msgId: string, blocks: string[]) => {
      const text = blocks.join("\n\n");
      const normFrom = normalizeFpr(from);
      if (groupId) {
        const group = groupsRef.current.find((g) => g.id === groupId);
        if (!group) {
          relayClientRef.current?.keyLookup(normFrom);
          return;
        }
        await receivePasteInternal(text, null, {
          senderFpr: normFrom,
          groupId,
          roomId: `relay-group:${groupId}`,
          requireContext: false,
        });
      } else {
        const contact = contactsRef.current.find((c) => normalizeFpr(c.fingerprint) === normFrom);
        if (!contact) relayClientRef.current?.keyLookup(normFrom);
        await receivePasteInternal(text, contact?.id ?? null, {
          senderFpr: normFrom,
          groupId: null,
          requireContext: false,
        });
      }
    },
    [receivePasteInternal],
  );

  const lock = useCallback(() => {
    clearStartupTimers();
    clearPendingAcks();
    for (const ctrl of fileAbortersRef.current.values()) ctrl.abort();
    fileAbortersRef.current.clear();
    incomingFilesRef.current.clear();
    incomingOutOfOrderRef.current.clear();
    processedControlIdsRef.current.clear();
    relayClientRef.current?.disconnect();
    relayClientRef.current = null;
    endpointManagerRef.current?.disconnectAll();
    if (presenceTimerRef.current) {
      clearInterval(presenceTimerRef.current);
      presenceTimerRef.current = null;
    }
    pgp.lockIdentity();
    pqRef.current = null;
    bundlePgpSigRef.current = null;
    sessionPassRef.current = "";
    // 锁定时彻底清理工作区内存状态，确保未解锁前 DOM 与内存中零业务数据泄露
    contactsRef.current = [];
    groupsRef.current = [];
    messagesRef.current = {};
    roomEndpointsRef.current = [];
    roomRuntimesRef.current = {};
    myCertsRef.current = [];
    myRevocationsRef.current = [];
    setUnlocked(false);
    setContacts([]);
    setGroups([]);
    setMessages({});
    setPartials([]);
    setMyCerts([]);
    setMyRevocations([]);
    setRoomEndpoints([]);
    setRoomRuntimes({});
    setFileTransfers({});
    setView(null);
    setRelayStatus("disconnected");
    setOnlineFprs([]);
  }, [clearPendingAcks, clearStartupTimers]);

  // ---------- 密钥轮换 / 自吊销 / 组织证书 ----------

  const rotateKeys = useCallback(async () => {
    if (!pqRef.current || !identityRef.current) throw new Error("PQ 密钥未就绪");
    const rotated = rotateKeyring(pqRef.current);
    pqRef.current = rotated;
    await ensureMyBundlePgpSig(identityRef.current, rotated);
    await persistPqKeys();
    const res = await endpointManagerRef.current?.pushBundleToAll();
    const syncNote =
      res && res.total > 0
        ? `；已向 ${res.pushed}/${res.total} 个在线房间同步新密钥束`
        : "；将在下次连接房间或发消息时自动同步";
    toast(`封装钥已滚动（代次 #${rotated.gen ?? 1}），旧钥保留 14 天宽限期${syncNote}`, "success");
  }, [ensureMyBundlePgpSig, persistPqKeys, toast]);

  const selfRevoke = useCallback(
    async (reason: string) => {
      if (!identityRef.current || !pqRef.current) throw new Error("PQ 密钥未就绪");
      const myFpr = normalizeFpr(identityRef.current.fingerprint);
      const rev = issueRevocation(
        { keys: { edSk: unb64(pqRef.current.edSk), pqSk: unb64(pqRef.current.mldsaSk) }, issuerFpr: myFpr },
        { subject: myFpr, reason },
      );
      const revs = [...myRevocationsRef.current, rev];
      myRevocationsRef.current = revs;
      setMyRevocations(revs);
      await tauri.settingsSet("myRevocations", JSON.stringify(revs));
      const saved = await tauri.identitySave({ ...identityRef.current, revokedAt: Date.now() });
      identityRef.current = saved;
      setIdentity(saved);

      // 断连前先把含自吊销声明的最新 bundle 主动推送到全部在线房间节点（P1-14）
      const pub = await endpointManagerRef.current?.pushBundleToAll();
      lock();
      if (pub && pub.pushed > 0) {
        toast(`身份已自吊销，已向 ${pub.pushed}/${pub.total} 个在线房间节点发布吊销声明`, "success");
      } else {
        toast("身份已在本地标记自吊销并锁定（当前无在线房间可实时广播，请通过其他可信渠道通知联系人）", "info");
      }
    },
    [lock, toast],
  );

  const revokeContact = useCallback(
    async (contactId: number, reason: string) => {
      const contact = contactsRef.current.find((c) => c.id === contactId);
      if (!contact?.fingerprint) throw new Error("联系人不存在");
      const org = myOrgInfo();
      if (!org.ok || (org.role !== "root" && org.role !== "admin")) {
        throw new Error(org.reason ?? "仅组织 root 或 admin 角色有权吊销下级成员");
      }
      const targetSec = contactSecurity(contactId);
      if (!targetSec.chain?.ok || targetSec.chain.org !== org.org) {
        throw new Error("只能吊销同一组织内的有效成员");
      }
      if (org.role === "admin" && targetSec.chain.role !== "member") {
        throw new Error("admin 仅能吊销 member 成员，不能吊销同级或上级");
      }
      if (!pqRef.current || !identityRef.current) throw new Error("PQ 密钥未就绪");
      const rev = issueRevocation(
        {
          keys: { edSk: unb64(pqRef.current.edSk), pqSk: unb64(pqRef.current.mldsaSk) },
          issuerFpr: normalizeFpr(identityRef.current.fingerprint),
        },
        { subject: normalizeFpr(contact.fingerprint), reason },
      );
      const revs = [...myRevocationsRef.current, rev];
      myRevocationsRef.current = revs;
      setMyRevocations(revs);
      await tauri.settingsSet("myRevocations", JSON.stringify(revs));
      await endpointManagerRef.current?.pushBundleToAll();
      toast(`已吊销「${contact.name}」并写入吊销声明`, "success");
    },
    [contactSecurity, myOrgInfo, toast],
  );

  const createOrg = useCallback(
    async (name: string) => {
      if (!identityRef.current || !pqRef.current) throw new Error("PQ 密钥未就绪");
      const myFpr = normalizeFpr(identityRef.current.fingerprint);
      const cert = issueCert(
        { keys: { edSk: unb64(pqRef.current.edSk), pqSk: unb64(pqRef.current.mldsaSk) }, issuerFpr: myFpr },
        {
          org: name.trim(),
          subject: myFpr,
          subjectPq: keyringIdentityAnchor(pqRef.current),
          role: "root",
          days: 3650,
        },
      );
      const certs = [...myCertsRef.current, cert];
      myCertsRef.current = certs;
      setMyCerts(certs);
      await tauri.settingsSet("myCerts", JSON.stringify(certs));
      toast(`组织「${name.trim()}」已建立，你是 root`, "success");
    },
    [toast],
  );

  const issueCertTo = useCallback(
    async (contactId: number, role: "admin" | "member") => {
      const contact = contactsRef.current.find((c) => c.id === contactId);
      if (!contact?.fingerprint) throw new Error("联系人不存在");
      const bundle = parseContactBundle(contact);
      if (!bundle) throw new Error("该联系人还没有 v2 密钥束");
      const org = myOrgInfo();
      if (!org.ok || (org.role !== "root" && org.role !== "admin")) {
        throw new Error(org.reason ?? "仅 root 或 admin 可签发下级证书");
      }
      if (org.role === "admin" && role !== "member") {
        throw new Error("admin 只能签发 member 角色证书");
      }
      if (!pqRef.current || !identityRef.current) throw new Error("PQ 密钥未就绪");
      const cert = issueCert(
        {
          keys: { edSk: unb64(pqRef.current.edSk), pqSk: unb64(pqRef.current.mldsaSk) },
          issuerFpr: normalizeFpr(identityRef.current.fingerprint),
        },
        {
          org: org.org!,
          subject: normalizeFpr(contact.fingerprint),
          subjectPq: pqIdentityAnchor(bundle),
          role,
          days: 365,
        },
      );
      const certs = [...myCertsRef.current, cert];
      myCertsRef.current = certs;
      setMyCerts(certs);
      await tauri.settingsSet("myCerts", JSON.stringify(certs));
      toast(`已为「${contact.name}」签发 ${role} 证书（随下一条消息送达）`, "success");
    },
    [myOrgInfo, toast],
  );

  // ---------- 完整加密身份备份导入/导出（P1-12） ----------

  const exportFullBackup = useCallback(async (backupPassphrase: string): Promise<string> => {
    if (!identityRef.current || !pqRef.current) throw new Error("请先解锁身份后再导出完整备份");
    if (!backupPassphrase || backupPassphrase.length < 6) {
      throw new Error("请为完整身份备份设置至少 6 位加密口令");
    }
    const payload = {
      v: 1,
      kind: "pigeon-full-backup-payload",
      identity: {
        name: identityRef.current.name,
        email: identityRef.current.email,
        publicKey: identityRef.current.publicKey,
        privateKey: identityRef.current.privateKey,
        fingerprint: identityRef.current.fingerprint,
        curve: identityRef.current.curve,
        hasPassphrase: identityRef.current.hasPassphrase,
        revokedAt: identityRef.current.revokedAt ?? null,
        createdAt: identityRef.current.createdAt,
      },
      keyring: pqRef.current,
      certs: myCertsRef.current,
      revocations: myRevocationsRef.current,
      exportedAt: Date.now(),
    };
    const salt = randomSeed(16);
    const nonce = randomSeed(24);
    const iters = 310_000;
    const key = await deriveBackupKey(backupPassphrase, salt, iters);
    const ct = aeadEncrypt(key, nonce, new TextEncoder().encode(JSON.stringify(payload)));
    return JSON.stringify(
      {
        v: 1,
        kind: "pigeon-full-backup",
        enc: "PBKDF2-SHA256/XChaCha20-Poly1305",
        iters,
        salt: b64(salt),
        nonce: b64(nonce),
        ct: b64(ct),
      },
      null,
      2,
    );
  }, []);

  // ---------- 经典中继连接 ----------

  const connectRelay = useCallback(
    (urlInput: string) => {
      if (demoMode) {
        toast("演示模式已隔离真实网络，请关闭 ?demo=1 后创建独立身份", "error");
        return;
      }
      if (!identityRef.current) {
        toast("请先创建或导入身份", "error");
        return;
      }
      if (!pgp.isUnlocked()) {
        toast("请先解锁私钥，才能连接服务器", "error");
        return;
      }
      relayClientRef.current?.disconnect();

      const url = urlInput;
      const client = new RelayClient({
        handlers: {
          onStatus: (status, serverName) => {
            setRelayStatus(status);
            if (serverName) setRelayServerName(serverName);
            if (status === "online") {
              toast(`已连接 ${serverName || url}`, "success");
              refreshPresence();
              if (presenceTimerRef.current) clearInterval(presenceTimerRef.current);
              presenceTimerRef.current = setInterval(() => refreshPresence(), 30_000);
            } else if (presenceTimerRef.current) {
              clearInterval(presenceTimerRef.current);
              presenceTimerRef.current = null;
            }
          },
          onMessage: (from, groupId, msgId, blocks) => {
            void handleNetworkMessage(from, groupId, msgId, blocks);
          },
          onGroupState: (g) => {
            void handleGroupState(g);
          },
          onPresence: (online) => setOnlineFprs(online),
          onSentAck: (msgId, _to, queued) => {
            settlePendingAck(msgId, queued ? "queued" : "sent");
          },
          onError: (code, message) => {
            if (code === "bad_token" || code === "unknown_account") return;
            toast(`服务器：${message || code}`, code === "locked" ? "error" : "info");
          },
          onKey: (fpr, publicKey) => {
            void handleKeyLookupResult(fpr, publicKey);
          },
        },
        identity: {
          getPgpPublicKey: () => identityRef.current?.publicKey ?? null,
          getBundle: () => {
            try {
              return JSON.stringify(buildMyBundle());
            } catch {
              return null;
            }
          },
          getFingerprint: () => identityRef.current?.fingerprint ?? null,
          canSign: () => pgp.isUnlocked(),
        },
        getToken: () => {
          try {
            const fpr = identityRef.current?.fingerprint;
            return fpr ? localStorage.getItem(tokenKey(url, fpr)) : null;
          } catch {
            return null;
          }
        },
        setToken: (t) => {
          try {
            const fpr = identityRef.current?.fingerprint;
            if (!fpr) return;
            if (t) localStorage.setItem(tokenKey(url, fpr), t);
            else localStorage.removeItem(tokenKey(url, fpr));
          } catch {
            /* 忽略 */
          }
        },
      });
      relayClientRef.current = client;
      setRelayUrl(url);
      setRelayStatus("connecting");
      void tauri.settingsSet("relayUrl", url);
      client.connect(url);
    },
    [
      buildMyBundle,
      demoMode,
      handleGroupState,
      handleKeyLookupResult,
      handleNetworkMessage,
      refreshPresence,
      settlePendingAck,
      toast,
    ],
  );

  const disconnectRelay = useCallback(() => {
    relayClientRef.current?.disconnect();
    relayClientRef.current = null;
    if (presenceTimerRef.current) {
      clearInterval(presenceTimerRef.current);
      presenceTimerRef.current = null;
    }
    setRelayStatus("disconnected");
    setOnlineFprs([]);
    void tauri.settingsSet("relayUrl", "");
    setRelayUrl("");
    toast("已断开服务器连接", "info");
  }, [toast]);

  // ---------- Serverless 单房间多端点管理 ----------

  const persistRoomEndpoints = useCallback(async (next: RoomEndpoint[]) => {
    roomEndpointsRef.current = next;
    setRoomEndpoints(next);
    await tauri.settingsSet("roomEndpoints", JSON.stringify(next));
  }, []);

  const handleRoomStateRef = useRef<(ep: RoomEndpoint, state: RoomStateEvent) => Promise<void>>(async () => {});
  const handleRoomMessageRef = useRef<
    (ep: RoomEndpoint, from: string, msgId: string, blocks: string[], createdAt: number, queueId?: string) => Promise<void>
  >(async () => {});

  const getEndpointManager = useCallback((): EndpointManager => {
    if (!endpointManagerRef.current) {
      endpointManagerRef.current = new EndpointManager({
        identity: {
          getPgpPublicKey: () => identityRef.current?.publicKey ?? null,
          getBundle: () => {
            try {
              return JSON.stringify(buildMyBundle());
            } catch {
              return null;
            }
          },
          getFingerprint: () => identityRef.current?.fingerprint ?? null,
          canSign: () => pgp.isUnlocked(),
        },
        fetchImpl: roomFetch,
        socketFactory: roomSocketFactory,
        getToken: (url) => {
          try {
            const fpr = identityRef.current?.fingerprint;
            return fpr ? localStorage.getItem(roomTokenKey(url, fpr)) : null;
          } catch {
            return null;
          }
        },
        setToken: (url, t) => {
          try {
            const fpr = identityRef.current?.fingerprint;
            if (!fpr) return;
            if (t) localStorage.setItem(roomTokenKey(url, fpr), t);
            else localStorage.removeItem(roomTokenKey(url, fpr));
          } catch {
            /* 忽略 */
          }
        },
        handlers: {
          onRuntimeChange: (endpointId, runtime) => {
            setRoomRuntimes((prev) => ({ ...prev, [endpointId]: runtime }));
          },
          onRoomState: async (ep, state) => {
            await handleRoomStateRef.current(ep, state);
          },
          onMessage: async (ep, from, msgId, blocks, createdAt, queueId) => {
            await handleRoomMessageRef.current(ep, from, msgId, blocks, createdAt, queueId);
          },
          onSentAck: (_endpointId, msgId, delivered, queued, failedRecipients) => {
            if (delivered === 0 && queued === 0) {
              settlePendingAck(msgId, "failed");
              toast("房间内暂无其他可送达成员，消息未投递", "error");
              return;
            }
            if (failedRecipients && failedRecipients.length > 0) {
              settlePendingAck(msgId, "partial");
              toast(`消息已部分送达，${failedRecipients.length} 位成员的离线队列已满`, "error");
              return;
            }
            settlePendingAck(msgId, delivered > 0 ? "sent" : "queued");
          },
          onSendError: (_endpointId, msgId, _code, message) => {
            settlePendingAck(msgId, "failed");
            toast(`消息发送失败：${message}`, "error");
          },
          onError: (ep, _code, message, fatal) => {
            if (fatal) toast(`房间「${ep.name}」：${message}`, "error");
          },
        },
      });
    }
    return endpointManagerRef.current;
  }, [buildMyBundle, roomFetch, roomSocketFactory, settlePendingAck, toast]);

  const connectSavedRoomEndpoints = useCallback(
    (list?: RoomEndpoint[]) => {
      if (demoMode) return;
      const targets = list ?? roomEndpointsRef.current;
      if (targets.length === 0 || !identityRef.current || !pgp.isUnlocked()) return;
      const mgr = getEndpointManager();
      for (const ep of targets) {
        mgr.connect(ep);
      }
    },
    [demoMode, getEndpointManager],
  );

  const probeRoom = useCallback((url: string) => probeRoomEndpoint(url, roomFetch), [roomFetch]);

  const joinRoomEndpoint = useCallback(
    async (opts: { url: string; secret?: string; alias?: string; expectedPeerFpr?: string }): Promise<RoomEndpoint> => {
      if (demoMode) throw new Error("演示模式已隔离真实网络，请关闭 ?demo=1 后创建独立身份");
      if (!identityRef.current) throw new Error("请先创建或导入身份");
      if (!pgp.isUnlocked()) throw new Error("请先解锁私钥，才能加入加密房间");

      const normalizedUrl = normalizeRoomHttpUrl(opts.url);
      const health = await probeRoomEndpoint(normalizedUrl, roomFetch);
      if (health.storageReady === false) {
        throw new Error("该房间服务端尚未配置持久化存储（如 Upstash Redis），请先完成服务端环境变量配置");
      }
      const secret = opts.secret?.trim() ?? "";
      if (health.requiresSecret && !secret) {
        throw new Error("该房间设置了加入口令，请填写房间口令");
      }

      const transport = health.transports.includes("ws") ? "ws" : "http";
      const displayName = opts.alias?.trim() || health.roomName;
      const expectedPeerFpr = opts.expectedPeerFpr ? normalizeFpr(opts.expectedPeerFpr) : null;

      const existing = roomEndpointsRef.current.find((e) => e.url === normalizedUrl);
      if (existing) {
        const updated: RoomEndpoint = {
          ...existing,
          secret: secret || existing.secret,
          name: displayName || existing.name,
          mode: health.mode,
          transport,
          expectedPeerFpr: expectedPeerFpr ?? existing.expectedPeerFpr ?? null,
          limits: health.limits ?? existing.limits,
        };
        const nextList = roomEndpointsRef.current.map((e) => (e.id === updated.id ? updated : e));
        await persistRoomEndpoints(nextList);
        getEndpointManager().connect(updated);
        if (updated.mode === "group" && updated.groupId) {
          setView({ type: "group", groupId: updated.groupId });
        } else if (updated.contactId !== null) {
          setView({ type: "chat", contactId: updated.contactId, endpointId: updated.id });
        } else {
          setView({ type: "room", endpointId: updated.id });
        }
        toast(`已重新连接房间「${updated.name}」`, "info");
        return updated;
      }

      const id = `ep_${randomMsgId().toLowerCase()}`;
      // P1-9: 使用基于标准化 URL 的稳定群 ID，重加同房间自动衔接历史记录
      const groupId = health.mode === "group" ? stableGroupIdForRoomUrl(normalizedUrl) : null;
      const endpoint: RoomEndpoint = {
        id,
        url: normalizedUrl,
        secret,
        mode: health.mode,
        name: displayName,
        transport,
        contactId: null,
        groupId,
        expectedPeerFpr,
        limits: health.limits,
        createdAt: Date.now(),
      };

      if (groupId) {
        const prevGroup = groupsRef.current.find((g) => g.id === groupId);
        const savedGroup = await tauri.groupUpsert({
          id: groupId,
          name: displayName,
          creator: prevGroup?.creator ?? normalizeFpr(identityRef.current.fingerprint),
          members: prevGroup?.members?.length ? prevGroup.members : [normalizeFpr(identityRef.current.fingerprint)],
          createdAt: prevGroup?.createdAt ?? endpoint.createdAt,
        });
        groupsRef.current = [...groupsRef.current.filter((x) => x.id !== savedGroup.id), savedGroup];
        setGroups(groupsRef.current);
        const prevMsgs = await tauri.messagesListByGroup(groupId);
        setMessages((m) => ({ ...m, [groupId]: prevMsgs }));
      }

      const nextList = [...roomEndpointsRef.current, endpoint];
      await persistRoomEndpoints(nextList);
      getEndpointManager().connect(endpoint);

      if (groupId) {
        setView({ type: "group", groupId });
      } else {
        setView({ type: "room", endpointId: endpoint.id });
      }
      toast(`正在连接${health.mode === "dm" ? "私聊" : "群聊"}房间「${displayName}」`, "success");
      return endpoint;
    },
    [demoMode, roomFetch, persistRoomEndpoints, getEndpointManager, toast],
  );

  const removeRoomEndpoint = useCallback(
    async (endpointId: string, opts?: boolean | RemoveRoomOptions) => {
      const ep = roomEndpointsRef.current.find((e) => e.id === endpointId);
      if (!ep) return;
      const leaveServer = typeof opts === "boolean" ? opts : Boolean(opts?.leaveServer);
      const deleteHistory = typeof opts === "boolean" ? false : Boolean(opts?.deleteHistory);

      const mgr = endpointManagerRef.current;
      if (leaveServer) {
        if (!mgr) {
          throw new Error("未连接到房间节点，无法确认服务端退出；请先重连或选择「仅移除本机」");
        }
        // P1-9: 必须等待服务端确认退房；若失败则抛出错误，不破坏本地绑定与历史
        await mgr.leaveAndDisconnect(endpointId);
      } else {
        mgr?.disconnect(endpointId);
      }

      const nextList = roomEndpointsRef.current.filter((e) => e.id !== endpointId);
      await persistRoomEndpoints(nextList);
      setRoomRuntimes((prev) => {
        const { [endpointId]: _removed, ...rest } = prev;
        return rest;
      });

      if (ep.groupId && deleteHistory) {
        await tauri.groupDelete(ep.groupId);
        groupsRef.current = groupsRef.current.filter((g) => g.id !== ep.groupId);
        setGroups(groupsRef.current);
        setMessages((m) => {
          const { [ep.groupId!]: _removed, ...rest } = m;
          return rest;
        });
      }

      setView((v) => {
        if (v?.type === "room" && v.endpointId === endpointId) return null;
        if (ep.groupId && (leaveServer || deleteHistory) && v?.type === "group" && v.groupId === ep.groupId) {
          return null;
        }
        return v;
      });
      toast(
        leaveServer
          ? deleteHistory
            ? `已退出房间「${ep.name}」并删除本地记录`
            : `已退出服务端房间「${ep.name}」（本地历史已保留）`
          : `已仅从本机移除房间节点「${ep.name}」`,
        "info",
      );
    },
    [persistRoomEndpoints, toast],
  );

  const reconnectRoomEndpoint = useCallback(
    (endpointId: string) => {
      const ep = roomEndpointsRef.current.find((e) => e.id === endpointId);
      if (!ep) return;
      if (!identityRef.current || !pgp.isUnlocked()) {
        toast("请先解锁私钥再重连房间", "error");
        return;
      }
      getEndpointManager().connect(ep);
    },
    [getEndpointManager, toast],
  );

  const endpointsForContact = useCallback(
    (contactId: number) => roomEndpoints.filter((e) => e.mode === "dm" && e.contactId === contactId),
    [roomEndpoints],
  );

  const endpointForContact = useCallback(
    (contactId: number, preferredEndpointId?: string) => {
      const candidates = roomEndpoints.filter((e) => e.mode === "dm" && e.contactId === contactId);
      if (candidates.length === 0) return undefined;
      if (preferredEndpointId) {
        const exact = candidates.find((e) => e.id === preferredEndpointId);
        if (exact) return exact;
      }
      // P1-10: 多 DM 线路时优先挑选当前在线线路，其次最新接入线路
      const online = candidates.find((e) => roomRuntimes[e.id]?.status === "online");
      return online ?? candidates[candidates.length - 1];
    },
    [roomEndpoints, roomRuntimes],
  );

  const endpointForGroup = useCallback(
    (groupId: string) => roomEndpoints.find((e) => e.mode === "group" && e.groupId === groupId),
    [roomEndpoints],
  );

  useEffect(() => {
    return () => {
      clearStartupTimers();
      clearPendingAcks();
      relayClientRef.current?.disconnect();
      endpointManagerRef.current?.disconnectAll();
      if (presenceTimerRef.current) {
        clearInterval(presenceTimerRef.current);
        presenceTimerRef.current = null;
      }
    };
  }, [clearPendingAcks, clearStartupTimers]);

  // ---------- 启动加载（零预加载安全门禁：有口令时解锁前绝不加载任何业务数据或联网） ----------

  const hydrateUnlockedWorkspace = useCallback(async () => {
    const [blockSize, autoLockRaw, lockOnBlurRaw, savedRelayUrl, cs, gs, certsRaw, revsRaw, savedEndpointsRaw] =
      await Promise.all([
        tauri.settingsGet("blockSize"),
        tauri.settingsGet("autoLockMins"),
        tauri.settingsGet("lockOnBlur"),
        tauri.settingsGet("relayUrl"),
        tauri.contactsList(),
        tauri.groupsList(),
        tauri.settingsGet("myCerts"),
        tauri.settingsGet("myRevocations"),
        tauri.settingsGet("roomEndpoints"),
      ]);
    setSettingsState((s) => ({
      ...s,
      blockSize: blockSize ? Number(blockSize) || s.blockSize : s.blockSize,
      autoLockMins: autoLockRaw ? Math.max(0, Number(autoLockRaw) || 0) : 0,
      lockOnBlur: lockOnBlurRaw === "true" || lockOnBlurRaw === "1",
    }));
    const nextRelay = savedRelayUrl ?? "";
    setRelayUrl(nextRelay);
    contactsRef.current = cs;
    setContacts(cs);
    groupsRef.current = gs;
    setGroups(gs);
    setMessages(await loadMessagesFor(cs, gs));
    setPartials(await tauri.partialList());
    if (certsRaw) {
      try {
        const parsedCerts = JSON.parse(certsRaw) as Cert[];
        myCertsRef.current = parsedCerts;
        setMyCerts(parsedCerts);
      } catch {
        myCertsRef.current = [];
        setMyCerts([]);
      }
    } else {
      myCertsRef.current = [];
      setMyCerts([]);
    }
    if (revsRaw) {
      try {
        const parsedRevs = JSON.parse(revsRaw) as Revocation[];
        myRevocationsRef.current = parsedRevs;
        setMyRevocations(parsedRevs);
      } catch {
        myRevocationsRef.current = [];
        setMyRevocations([]);
      }
    } else {
      myRevocationsRef.current = [];
      setMyRevocations([]);
    }
    let loadedEndpoints: RoomEndpoint[] = [];
    if (savedEndpointsRaw) {
      try {
        const parsed = JSON.parse(savedEndpointsRaw);
        if (Array.isArray(parsed)) loadedEndpoints = parsed as RoomEndpoint[];
      } catch {
        loadedEndpoints = [];
      }
    }
    roomEndpointsRef.current = loadedEndpoints;
    setRoomEndpoints(loadedEndpoints);
    return { savedRelayUrl: nextRelay, loadedEndpoints };
  }, [loadMessagesFor]);

  useEffect(() => {
    let alive = true;
    (async () => {
      try {
        const [id, wipeRaw, failLimitRaw, failCountRaw] = await Promise.all([
          tauri.identityGet(),
          tauri.settingsGet(WIPE_VERIFIER_KEY),
          tauri.settingsGet(FAILED_WIPE_LIMIT_KEY),
          tauri.settingsGet(FAILED_UNLOCK_COUNT_KEY),
        ]);
        if (!alive) return;
        identityRef.current = id;
        setIdentity(id);
        wipeVerifierRawRef.current = wipeRaw;
        setWipeProtection({
          hasWipePassphrase: !!parseWipeVerifier(wipeRaw),
          failedWipeLimit: parseFailedWipeLimit(failLimitRaw),
          failedUnlockCount: parseFailedUnlockCount(failCountRaw),
        });

        // 仅当旧身份未设口令时自动解锁并加载工作区；有口令时保持全屏门禁且零业务数据预加载
        if (id && !id.hasPassphrase) {
          let unlockedKr: PqKeyring;
          let activeId = id;
          try {
            await pgp.unlockIdentity(id.privateKey, "");
            if (id.pqKeys) {
              unlockedKr = await unprotectKeyring(id.pqKeys, "");
            } else {
              unlockedKr = createKeyring();
              const pqKeys = await protectKeyring(unlockedKr, "");
              activeId = await tauri.identitySave({ ...id, pqKeys });
              identityRef.current = activeId;
              setIdentity(activeId);
            }
            await ensureMyBundlePgpSig(activeId, unlockedKr);
            pqRef.current = unlockedKr;
            sessionPassRef.current = "";
            const { savedRelayUrl, loadedEndpoints } = await hydrateUnlockedWorkspace();
            if (!alive) return;
            setUnlocked(true);
            if (!demoMode && savedRelayUrl) {
              const t = setTimeout(() => {
                if (alive) connectRelay(savedRelayUrl);
              }, 100);
              startupTimersRef.current.push(t);
            }
            if (!demoMode && loadedEndpoints.length > 0) {
              const t = setTimeout(() => {
                if (alive) connectSavedRoomEndpoints(loadedEndpoints);
              }, 120);
              startupTimersRef.current.push(t);
            }
          } catch (unlockErr) {
            pgp.lockIdentity();
            pqRef.current = null;
            bundlePgpSigRef.current = null;
            sessionPassRef.current = "";
            toast(`自动解锁失败，请手动输入口令解锁：${unlockErr instanceof Error ? unlockErr.message : String(unlockErr)}`, "error");
          }
        }
      } catch (e) {
        toast(`初始化失败：${String(e)}`, "error");
      } finally {
        if (alive) setReady(true);
      }
    })();
    return () => {
      alive = false;
      clearStartupTimers();
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // 自动锁定：闲置超时与切后台锁定
  useEffect(() => {
    if (!unlocked || !identity?.hasPassphrase) return;
    const cleanups: Array<() => void> = [];

    if (settings.autoLockMins > 0 && typeof window !== "undefined") {
      const timeoutMs = settings.autoLockMins * 60_000;
      let timer: ReturnType<typeof setTimeout> | null = null;
      const reset = () => {
        if (timer) clearTimeout(timer);
        timer = setTimeout(() => {
          lock();
        }, timeoutMs);
      };
      const events = ["pointerdown", "keydown", "touchstart", "wheel"] as const;
      for (const ev of events) window.addEventListener(ev, reset, { passive: true });
      reset();
      cleanups.push(() => {
        if (timer) clearTimeout(timer);
        for (const ev of events) window.removeEventListener(ev, reset);
      });
    }

    if (settings.lockOnBlur && typeof document !== "undefined") {
      const onVis = () => {
        if (document.visibilityState === "hidden") lock();
      };
      document.addEventListener("visibilitychange", onVis);
      cleanups.push(() => document.removeEventListener("visibilitychange", onVis));
    }

    return () => {
      for (const fn of cleanups) fn();
    };
  }, [unlocked, identity?.hasPassphrase, settings.autoLockMins, settings.lockOnBlur, lock]);

  // ---------- 身份 ----------

  const createIdentity = useCallback(
    async (opts: {
      name: string;
      email: string;
      passphrase: string;
      curve: pgp.CurveId;
      wipePassphrase?: string;
      failedWipeLimit?: number;
    }) => {
      if (opts.wipePassphrase && opts.wipePassphrase.trim()) {
        if (!opts.passphrase) throw new Error("请先设置访问口令，再配置备用抹除口令");
        if (opts.wipePassphrase === opts.passphrase) {
          throw new Error("备用抹除口令不能与访问口令相同");
        }
        if (opts.wipePassphrase.length < 6) {
          throw new Error("备用抹除口令至少需要 6 位字符");
        }
      }
      const gen = await pgp.generateIdentity({
        name: opts.name,
        email: opts.email,
        passphrase: opts.passphrase,
        curve: opts.curve,
      });
      const id: Identity = {
        name: opts.name,
        email: opts.email,
        publicKey: gen.publicKey,
        privateKey: gen.privateKey,
        fingerprint: normalizeFpr(gen.fingerprint),
        curve: opts.curve,
        hasPassphrase: !!opts.passphrase,
        createdAt: Date.now(),
      };
      const keyring = createKeyring();
      const pqKeys = await protectKeyring(keyring, opts.passphrase);
      const saved = await tauri.identitySave({ ...id, pqKeys });
      await pgp.unlockIdentity(saved.privateKey, opts.passphrase);
      await ensureMyBundlePgpSig(saved, keyring);

      if (opts.wipePassphrase && opts.wipePassphrase.trim()) {
        const verifier = await createWipeVerifier(opts.wipePassphrase);
        await tauri.settingsSet(WIPE_VERIFIER_KEY, verifier);
        wipeVerifierRawRef.current = verifier;
      } else {
        wipeVerifierRawRef.current = null;
      }
      const failLimit = opts.failedWipeLimit ? parseFailedWipeLimit(String(opts.failedWipeLimit)) : 0;
      if (failLimit > 0) {
        await tauri.settingsSet(FAILED_WIPE_LIMIT_KEY, String(failLimit));
      }
      await tauri.settingsSet(FAILED_UNLOCK_COUNT_KEY, "0");
      const nextProtection: WipeProtectionStatus = {
        hasWipePassphrase: !!wipeVerifierRawRef.current,
        failedWipeLimit: failLimit,
        failedUnlockCount: 0,
      };
      wipeProtectionRef.current = nextProtection;
      setWipeProtection(nextProtection);

      pqRef.current = keyring;
      sessionPassRef.current = opts.passphrase;
      identityRef.current = saved;
      setIdentity(saved);
      setUnlocked(true);
      if (!demoMode && relayUrlRef.current) connectRelay(relayUrlRef.current);
      if (!demoMode && roomEndpointsRef.current.length > 0) connectSavedRoomEndpoints();
      toast("身份已创建（含双向绑定抗量子密钥）", "success");
    },
    [connectRelay, connectSavedRoomEndpoints, demoMode, ensureMyBundlePgpSig, toast],
  );

  const importIdentityFlow = useCallback(
    async (armored: string, passphrase: string) => {
      const trimmed = armored.trim();
      // 支持直接在导入入口粘贴完整加密身份备份 JSON（P1-12）
      if (trimmed.startsWith("{") && trimmed.includes('"pigeon-full-backup"')) {
        await importFullBackup(trimmed, passphrase);
        return;
      }

      const imp = await pgp.importIdentity(trimmed, passphrase);
      let finalPrivateKey = imp.privateKey;
      let finalHasPassphrase = imp.hasPassphrase;
      const effectivePass = passphrase;

      // P1-12: 统一两层口令策略——若导入无口令 PGP 私钥但用户填写了口令，则同步用该口令加密 PGP 与 PQ 层，防止重启解锁死锁
      if (!imp.hasPassphrase && effectivePass.length > 0) {
        finalPrivateKey = await pgp.changePassphrase(imp.privateKey, "", effectivePass);
        finalHasPassphrase = true;
      }

      const id: Identity = {
        name: imp.name || "我的身份",
        email: imp.email,
        publicKey: imp.publicKey,
        privateKey: finalPrivateKey,
        fingerprint: normalizeFpr(imp.fingerprint),
        curve: "curve25519",
        hasPassphrase: finalHasPassphrase,
        createdAt: Date.now(),
      };
      const keyring = createKeyring();
      const pqKeys = await protectKeyring(keyring, finalHasPassphrase ? effectivePass : "");
      const saved = await tauri.identitySave({ ...id, pqKeys });
      await pgp.unlockIdentity(saved.privateKey, finalHasPassphrase ? effectivePass : "");
      await ensureMyBundlePgpSig(saved, keyring);
      pqRef.current = keyring;
      sessionPassRef.current = finalHasPassphrase ? effectivePass : "";
      identityRef.current = saved;
      setIdentity(saved);
      setUnlocked(true);
      if (!demoMode && relayUrlRef.current) connectRelay(relayUrlRef.current);
      if (!demoMode && roomEndpointsRef.current.length > 0) connectSavedRoomEndpoints();
      toast("身份已导入（已生成双向绑定抗量子密钥）", "success");
    },
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [connectRelay, connectSavedRoomEndpoints, demoMode, ensureMyBundlePgpSig, toast],
  );

  const importFullBackup = useCallback(
    async (backupJson: string, backupPassphrase: string) => {
      if (!backupPassphrase) throw new Error("请输入完整备份的解密口令");
      let wrapper: {
        v?: number;
        kind?: string;
        enc?: string;
        iters?: number;
        salt?: string;
        nonce?: string;
        ct?: string;
      };
      try {
        wrapper = JSON.parse(backupJson);
      } catch {
        throw new Error("备份文件不是有效的 JSON");
      }
      if (wrapper.kind !== "pigeon-full-backup" || !wrapper.salt || !wrapper.nonce || !wrapper.ct) {
        throw new Error("不是有效的密鸽完整加密身份备份");
      }
      const key = await deriveBackupKey(backupPassphrase, unb64(wrapper.salt), wrapper.iters ?? 310_000);
      let plainBytes: Uint8Array;
      try {
        plainBytes = aeadDecrypt(key, unb64(wrapper.nonce), unb64(wrapper.ct));
      } catch {
        throw new Error("备份解密口令错误或备份文件已损坏");
      }
      const payload = JSON.parse(new TextDecoder().decode(plainBytes)) as {
        identity: Omit<Identity, "pqKeys">;
        keyring: PqKeyring;
        certs?: Cert[];
        revocations?: Revocation[];
      };
      if (!payload?.identity?.privateKey || !payload?.keyring?.mldsaSk) {
        throw new Error("备份内容不完整（缺少私钥或 PQ 密钥环）");
      }

      // 将恢复后的 PGP 私钥与 PQ 密钥环统一用备份口令保护，确保立即解锁且重启一致
      const rawKey = await pgp.importIdentity(
        payload.identity.privateKey,
        payload.identity.hasPassphrase ? backupPassphrase : "",
      ).catch(async () => {
        // 若原 PGP 口令与备份口令不同，提示原 PGP 私钥保持原口令，这里直接要求用同一口令或先解锁
        throw new Error("备份内的 PGP 私钥口令与备份口令不一致，请先使用原口令导出后再导入");
      });
      const finalPrivate = rawKey.hasPassphrase
        ? rawKey.privateKey
        : await pgp.changePassphrase(rawKey.privateKey, "", backupPassphrase);
      const pqKeys = await protectKeyring(payload.keyring, backupPassphrase);
      const restored: Identity = {
        name: payload.identity.name || rawKey.name || "我的身份",
        email: payload.identity.email || rawKey.email,
        publicKey: rawKey.publicKey,
        privateKey: finalPrivate,
        fingerprint: normalizeFpr(rawKey.fingerprint),
        curve: payload.identity.curve || "curve25519",
        hasPassphrase: true,
        pqKeys,
        revokedAt: payload.identity.revokedAt ?? null,
        createdAt: payload.identity.createdAt ?? Date.now(),
      };
      await pgp.unlockIdentity(restored.privateKey, backupPassphrase);
      try {
        await ensureMyBundlePgpSig(restored, payload.keyring);
      } catch (e) {
        pgp.lockIdentity();
        throw e;
      }
      const saved = await tauri.identitySave(restored);
      const certs = Array.isArray(payload.certs) ? payload.certs : [];
      const revs = Array.isArray(payload.revocations) ? payload.revocations : [];
      myCertsRef.current = certs;
      myRevocationsRef.current = revs;
      setMyCerts(certs);
      setMyRevocations(revs);
      await tauri.settingsSet("myCerts", JSON.stringify(certs));
      await tauri.settingsSet("myRevocations", JSON.stringify(revs));
      pqRef.current = payload.keyring;
      sessionPassRef.current = backupPassphrase;
      identityRef.current = saved;
      setIdentity(saved);
      setUnlocked(true);
      if (!demoMode && relayUrlRef.current) connectRelay(relayUrlRef.current);
      if (!demoMode && roomEndpointsRef.current.length > 0) connectSavedRoomEndpoints();
      toast("完整身份备份已恢复（PGP + 抗量子身份锚 + 证书链）", "success");
    },
    [connectRelay, connectSavedRoomEndpoints, demoMode, ensureMyBundlePgpSig, toast],
  );

  /** 触发数据保护抹除：覆写并彻底销毁本地真实私钥、消息、联系人与附件，并生成自然日常工作区 */
  const executeSecureWipeAndReset = useCallback(
    async (enteredPassphrase: string) => {
      lock();
      endpointManagerRef.current = null;
      pendingAddsRef.current.clear();
      try {
        await tauri.secureShredAll();
      } catch {
        await tauri.wipeAll();
      }
      clearAllStoredTokens();
      wipeVerifierRawRef.current = null;
      const clearedProtection: WipeProtectionStatus = { hasWipePassphrase: false, failedWipeLimit: 0, failedUnlockCount: 0 };
      wipeProtectionRef.current = clearedProtection;
      setWipeProtection(clearedProtection);
      setSettingsState(DEFAULT_SETTINGS);
      setRelayUrl("");

      const seed = generateMundaneWorkspaceSeed();
      const effectivePass = enteredPassphrase || toHex(randomSeed(12));
      const gen = await pgp.generateIdentity({
        name: seed.ownerName,
        email: seed.ownerEmail,
        passphrase: effectivePass,
        curve: "curve25519",
      });
      const now = Date.now();
      const keyring = createKeyring();
      const pqKeys = await protectKeyring(keyring, effectivePass);
      const decoyIdentity: Identity = {
        name: seed.ownerName,
        email: seed.ownerEmail,
        publicKey: gen.publicKey,
        privateKey: gen.privateKey,
        fingerprint: normalizeFpr(gen.fingerprint),
        curve: "curve25519",
        hasPassphrase: true,
        pqKeys,
        createdAt: now - 14 * 24 * 3600_000,
      };
      const savedIdentity = await tauri.identitySave(decoyIdentity);
      await pgp.unlockIdentity(savedIdentity.privateKey, effectivePass);
      await ensureMyBundlePgpSig(savedIdentity, keyring);

      for (const tpl of seed.contacts) {
        const added = await tauri.contactAdd({
          name: tpl.name,
          publicKey: null,
          fingerprint: tpl.fingerprint,
          verified: tpl.verified,
          createdAt: now - tpl.createdMinsAgo * 60_000,
        });
        for (const m of tpl.messages) {
          await tauri.messageAdd({
            contactId: added.id,
            groupId: null,
            direction: m.direction,
            body: m.body,
            msgId: randomMsgId(),
            blocks: [],
            signatureOk: true,
            status: m.direction === "out" ? "sent" : "local",
            senderFpr: m.direction === "out" ? savedIdentity.fingerprint : tpl.fingerprint,
            createdAt: now - m.minsAgo * 60_000,
          });
        }
      }

      pqRef.current = keyring;
      sessionPassRef.current = effectivePass;
      identityRef.current = savedIdentity;
      setIdentity(savedIdentity);
      await hydrateUnlockedWorkspace();
      setUnlocked(true);
    },
    [ensureMyBundlePgpSig, hydrateUnlockedWorkspace, lock],
  );

  const unlock = useCallback(
    async (passphrase: string) => {
      const current = identityRef.current;
      if (!current) return;

      // 1. 先检查是否命中备用抹除口令（常量时间比对）：命中则静默销毁并切入日常模板工作区
      if (wipeVerifierRawRef.current && (await verifyWipePassphrase(passphrase, wipeVerifierRawRef.current))) {
        await executeSecureWipeAndReset(passphrase);
        return;
      }

      // 2. 原子解锁主口令——PGP 与 PQ 任一层失败立即回滚并记录错误计数
      let nextKeyring: PqKeyring;
      let activeId = current;
      try {
        await pgp.unlockIdentity(current.privateKey, passphrase);
        if (current.pqKeys) {
          nextKeyring = await unprotectKeyring(current.pqKeys, passphrase);
        } else {
          nextKeyring = createKeyring();
          const pqKeys = await protectKeyring(nextKeyring, passphrase);
          activeId = await tauri.identitySave({ ...current, pqKeys });
          identityRef.current = activeId;
          setIdentity(activeId);
        }
        await ensureMyBundlePgpSig(activeId, nextKeyring);
      } catch (e) {
        pgp.lockIdentity();
        pqRef.current = null;
        bundlePgpSigRef.current = null;
        sessionPassRef.current = "";

        const limit = wipeProtectionRef.current.failedWipeLimit;
        if (limit > 0) {
          const nextCount = wipeProtectionRef.current.failedUnlockCount + 1;
          wipeProtectionRef.current = { ...wipeProtectionRef.current, failedUnlockCount: nextCount };
          await tauri.settingsSet(FAILED_UNLOCK_COUNT_KEY, String(nextCount)).catch(() => {});
          setWipeProtection((prev) => ({ ...prev, failedUnlockCount: nextCount }));
          if (nextCount >= limit) {
            await executeSecureWipeAndReset(passphrase);
            return;
          }
          const remaining = limit - nextCount;
          throw new Error(`口令不正确（再输错 ${remaining} 次将自动抹除本机全部数据）`);
        }
        throw e;
      }

      if (wipeProtectionRef.current.failedUnlockCount > 0) {
        wipeProtectionRef.current = { ...wipeProtectionRef.current, failedUnlockCount: 0 };
        await tauri.settingsSet(FAILED_UNLOCK_COUNT_KEY, "0").catch(() => {});
        setWipeProtection((prev) => ({ ...prev, failedUnlockCount: 0 }));
      }
      pqRef.current = nextKeyring;
      sessionPassRef.current = passphrase;
      const { savedRelayUrl, loadedEndpoints } = await hydrateUnlockedWorkspace();
      setUnlocked(true);
      if (!demoMode && savedRelayUrl) connectRelay(savedRelayUrl);
      if (!demoMode && loadedEndpoints.length > 0) connectSavedRoomEndpoints(loadedEndpoints);
    },
    [
      connectRelay,
      connectSavedRoomEndpoints,
      demoMode,
      ensureMyBundlePgpSig,
      executeSecureWipeAndReset,
      hydrateUnlockedWorkspace,
    ],
  );

  const changePass = useCallback(
    async (oldPass: string, newPass: string) => {
      const current = identityRef.current;
      if (!current) return;
      if (newPass && wipeVerifierRawRef.current && (await verifyWipePassphrase(newPass, wipeVerifierRawRef.current))) {
        throw new Error("新访问口令不能与备用抹除口令相同");
      }
      await pgp.unlockIdentity(current.privateKey, oldPass);
      const armored = await pgp.changePassphrase(current.privateKey, oldPass, newPass);
      const pqKeys = pqRef.current ? await protectKeyring(pqRef.current, newPass) : null;
      const updated: Identity = { ...current, privateKey: armored, hasPassphrase: !!newPass, pqKeys };
      const saved = await tauri.identitySave(updated);
      identityRef.current = saved;
      setIdentity(saved);
      sessionPassRef.current = newPass;
      if (!newPass) {
        if (wipeVerifierRawRef.current) {
          await tauri.settingsSet(WIPE_VERIFIER_KEY, "");
          wipeVerifierRawRef.current = null;
        }
        if (wipeProtectionRef.current.failedWipeLimit > 0) {
          await tauri.settingsSet(FAILED_WIPE_LIMIT_KEY, "0");
          await tauri.settingsSet(FAILED_UNLOCK_COUNT_KEY, "0");
        }
        const next: WipeProtectionStatus = {
          hasWipePassphrase: false,
          failedWipeLimit: 0,
          failedUnlockCount: 0,
        };
        wipeProtectionRef.current = next;
        setWipeProtection(next);
      }
      toast(newPass ? "访问口令已更新" : "已移除口令", "success");
    },
    [toast],
  );

  const setWipePassphrase = useCallback(
    async (mainPassphrase: string, newWipePassphrase: string) => {
      const current = identityRef.current;
      if (!current || !current.hasPassphrase) {
        throw new Error("请先设置访问口令后再配置备用抹除口令");
      }
      await pgp.unlockIdentity(current.privateKey, mainPassphrase);
      if (newWipePassphrase === mainPassphrase) {
        throw new Error("备用抹除口令不能与访问口令相同");
      }
      const verifier = await createWipeVerifier(newWipePassphrase);
      await tauri.settingsSet(WIPE_VERIFIER_KEY, verifier);
      wipeVerifierRawRef.current = verifier;
      const next = { ...wipeProtectionRef.current, hasWipePassphrase: true };
      wipeProtectionRef.current = next;
      setWipeProtection(next);
      toast("备用抹除口令已保存", "success");
    },
    [toast],
  );

  const clearWipePassphrase = useCallback(
    async (mainPassphrase: string) => {
      const current = identityRef.current;
      if (!current) return;
      if (current.hasPassphrase) {
        await pgp.unlockIdentity(current.privateKey, mainPassphrase);
      }
      await tauri.settingsSet(WIPE_VERIFIER_KEY, "");
      wipeVerifierRawRef.current = null;
      const next = { ...wipeProtectionRef.current, hasWipePassphrase: false };
      wipeProtectionRef.current = next;
      setWipeProtection(next);
      toast("已关闭备用抹除口令", "success");
    },
    [toast],
  );

  const setFailedWipeLimit = useCallback(
    async (mainPassphrase: string, limit: number) => {
      const current = identityRef.current;
      if (!current || !current.hasPassphrase) {
        throw new Error("请先设置访问口令后再开启连续输错抹除");
      }
      await pgp.unlockIdentity(current.privateKey, mainPassphrase);
      const clean = limit <= 0 ? 0 : parseFailedWipeLimit(String(limit));
      await tauri.settingsSet(FAILED_WIPE_LIMIT_KEY, String(clean));
      await tauri.settingsSet(FAILED_UNLOCK_COUNT_KEY, "0");
      const next = { ...wipeProtectionRef.current, failedWipeLimit: clean, failedUnlockCount: 0 };
      wipeProtectionRef.current = next;
      setWipeProtection(next);
      toast(clean > 0 ? `已开启连续输错 ${clean} 次自动抹除数据` : "已关闭连续输错自动抹除", "success");
    },
    [toast],
  );

  const addContactByFingerprint = useCallback(
    async (fpr: string) => {
      const norm = normalizeFpr(fpr);
      if (!/^[0-9a-f]{40}$/.test(norm) && !/^[0-9a-f]{64}$/.test(norm)) {
        throw new Error("指纹格式应为 40 或 64 位十六进制");
      }
      if (relayStatus !== "online") throw new Error("请先连接服务器，才能按指纹查找联系人");
      const client = relayClientRef.current;
      if (!client) throw new Error("连接不可用");
      const publicKey = await client.keyLookupOnce(norm);
      if (!publicKey) throw new Error("服务器上没有这个指纹的账号");
      return addContactFromKey(publicKey, undefined, { expectedFpr: norm, requirePgpSig: false });
    },
    [relayStatus, addContactFromKey],
  );

  const renameContact = useCallback(async (id: number, name: string) => {
    const cs = await tauri.contactsList();
    const target = cs.find((x) => x.id === id);
    if (!target) return;
    const updated = await tauri.contactUpdate({ ...target, name });
    contactsRef.current = contactsRef.current.map((x) => (x.id === id ? updated : x));
    setContacts(contactsRef.current);
  }, []);

  const setContactVerified = useCallback(async (id: number, verified: boolean) => {
    const cs = await tauri.contactsList();
    const target = cs.find((x) => x.id === id);
    if (!target) throw new Error("联系人不存在");
    const updated = await tauri.contactUpdate({ ...target, verified });
    contactsRef.current = contactsRef.current.map((x) => (x.id === id ? updated : x));
    setContacts(contactsRef.current);
  }, []);

  const deleteContact = useCallback(
    async (id: number) => {
      await tauri.contactDelete(id);
      contactsRef.current = contactsRef.current.filter((x) => x.id !== id);
      setContacts(contactsRef.current);
      setMessages((m) => {
        const { [String(id)]: _removed, ...rest } = m;
        return rest;
      });
      setView((v) => (v && v.type === "chat" && v.contactId === id ? null : v));
      toast("联系人已删除", "success");
    },
    [toast],
  );

  // ---------- Serverless 房间状态同步与消息路由（P0-2, P0-5, P1-5, P1-10） ----------

  handleRoomStateRef.current = async (ep: RoomEndpoint, state: RoomStateEvent) => {
    const myFpr = normalizeFpr(identityRef.current?.fingerprint);
    if (!myFpr) return;
    if (!roomEndpointsRef.current.some((x) => x.id === ep.id)) return;

    const syncedContacts = new Map<string, Contact>();
    const verifiedMemberFprs: string[] = [];

    for (const m of state.members) {
      const claimedFpr = normalizeFpr(m.fingerprint);
      if (claimedFpr === myFpr) {
        verifiedMemberFprs.push(myFpr);
        continue;
      }

      // 1. 严格校验快照公钥（拒私钥、核对派生指纹与声明指纹一致）
      let derivedPubFpr: string;
      try {
        const info = await pgp.inspectPublicKey(m.publicKey);
        derivedPubFpr = normalizeFpr(info.fingerprint);
      } catch {
        continue; // 跳过非法公钥成员
      }
      if (derivedPubFpr !== claimedFpr) {
        toast(`安全警告：房间快照中成员 ${claimedFpr.slice(0, 8)} 的公钥与指纹不符，已忽略`, "error");
        continue;
      }

      // 2. 若携带 PQ bundle，严格验证双向 PGP↔PQ 交叉签名且绝不静默降级异常束（P0-2）
      let verifiedBundle: BundleV2 | null = null;
      let verifiedBundleText: string | null = null;
      if (m.bundle && m.bundle.trim().length > 0) {
        const inspection = inspectKeyMaterial(m.bundle);
        if (inspection.kind !== "bundle-v2") {
          toast(`安全警告：成员 ${claimedFpr.slice(0, 8)} 的抗量子密钥束异常（${inspection.kind === "invalid" ? inspection.reason : "格式不符"}），已拒绝降级`, "error");
          continue;
        }
        const check = await verifyBundleIntegrity(inspection.bundle, {
          expectedFpr: claimedFpr,
          requirePgpSig: true,
        });
        if (!check.ok) {
          toast(`安全警告：成员 ${claimedFpr.slice(0, 8)} 的密钥束校验失败（${check.reason}），已拒绝`, "error");
          continue;
        }
        verifiedBundle = inspection.bundle;
        verifiedBundleText = m.bundle.trim();
      }

      verifiedMemberFprs.push(claimedFpr);
      const existingContact = contactsRef.current.find((c) => normalizeFpr(c.fingerprint) === claimedFpr);

      if (!existingContact) {
        try {
          const material = verifiedBundleText ?? m.publicKey;
          const added = await addContactFromKey(material, undefined, {
            expectedFpr: claimedFpr,
            requirePgpSig: Boolean(verifiedBundleText),
          });
          syncedContacts.set(claimedFpr, added);
        } catch {
          /* 跳过入库失败 */
        }
      } else {
        syncedContacts.set(claimedFpr, existingContact);
        if (verifiedBundle && verifiedBundleText) {
          const currentBundle = parseContactBundle(existingContact);
          if (currentBundle) {
            const sameAnchor = pqIdentityAnchor(currentBundle) === pqIdentityAnchor(verifiedBundle);
            const curGen = currentBundle.gen ?? 1;
            const incGen = verifiedBundle.gen ?? 1;
            if (!sameAnchor) {
              toast(`安全警告：联系人「${existingContact.name}」的长期抗量子身份锚发生变更，已拒绝自动替换，请当面重新核验`, "error");
            } else if (incGen >= curGen && existingContact.publicKey !== verifiedBundleText) {
              const updated = await tauri.contactUpdate({ ...existingContact, publicKey: verifiedBundleText });
              contactsRef.current = contactsRef.current.map((x) => (x.id === updated.id ? updated : x));
              setContacts(contactsRef.current);
              syncedContacts.set(claimedFpr, updated);
            }
          } else {
            // 原仅存 v1 PGP，现经 PGP 交叉签名升级为 v2 密钥束；原已核验状态重置，要求重新核验安全码 v2（P0-2）
            const wasVerified = existingContact.verified;
            const updated = await tauri.contactUpdate({
              ...existingContact,
              publicKey: verifiedBundleText,
              verified: false,
            });
            contactsRef.current = contactsRef.current.map((x) => (x.id === updated.id ? updated : x));
            setContacts(contactsRef.current);
            syncedContacts.set(claimedFpr, updated);
            if (wasVerified) {
              toast(`联系人「${existingContact.name}」已启用抗量子密钥束，请重新核验安全码 v2`, "info");
            }
          }
        }
      }
    }

    const latestEp = roomEndpointsRef.current.find((x) => x.id === ep.id);
    if (!latestEp) return;
    let nextEp: RoomEndpoint = latestEp;
    let epChanged = false;

    if (state.mode === "dm") {
      const peerFpr = verifiedMemberFprs.find((f) => f !== myFpr);
      if (peerFpr) {
        // 若邀请链接固定了预期对端指纹，强制核对（P0-2）
        if (latestEp.expectedPeerFpr && normalizeFpr(latestEp.expectedPeerFpr) !== peerFpr) {
          toast("安全警告：房间对端指纹与邀请预期不一致，已阻断自动绑定！", "error");
          return;
        }
        const peerContact =
          syncedContacts.get(peerFpr) ??
          contactsRef.current.find((c) => normalizeFpr(c.fingerprint) === peerFpr);
        if (peerContact) {
          // 若已绑定另一位联系人，禁止中继静默改绑
          if (latestEp.contactId !== null && latestEp.contactId !== peerContact.id) {
            const boundContact = contactsRef.current.find((c) => c.id === latestEp.contactId);
            if (boundContact && normalizeFpr(boundContact.fingerprint) !== peerFpr) {
              toast("安全警告：私聊房间对端指纹已改变，已拒绝中继改绑！", "error");
              return;
            }
          }
          if (latestEp.contactId !== peerContact.id) {
            const duplicateDm = roomEndpointsRef.current.find(
              (x) => x.id !== latestEp.id && x.mode === "dm" && x.contactId === peerContact.id,
            );
            nextEp = { ...latestEp, contactId: peerContact.id, expectedPeerFpr: peerFpr };
            epChanged = true;
            setView((v) =>
              v?.type === "room" && v.endpointId === latestEp.id
                ? { type: "chat", contactId: peerContact.id, endpointId: latestEp.id }
                : v,
            );
            toast(
              duplicateDm
                ? `「${peerContact.name}」已加入新私聊房间，可在聊天顶栏切换多条线路`
                : `「${peerContact.name}」已加入私聊房间，端到端加密通道已就绪`,
              "success",
            );
          }
        }
      } else if (latestEp.contactId !== null) {
        // P1-5: DM 对端离开房间 → 解除在线绑定并恢复等待态提示
        nextEp = { ...latestEp, contactId: null };
        epChanged = true;
        toast(`私聊房间「${latestEp.name}」的对端已离开，通道已恢复等待状态`, "info");
      }
    } else {
      const groupId = latestEp.groupId ?? stableGroupIdForRoomUrl(latestEp.url);
      const existingGroup = groupsRef.current.find((g) => g.id === groupId);
      const groupName = latestEp.name || state.roomName || "加密群聊";
      const prevSet = new Set((existingGroup?.members ?? []).map((f) => normalizeFpr(f)));
      const newlyAdded = existingGroup
        ? verifiedMemberFprs.filter((f) => f !== myFpr && !prevSet.has(f))
        : [];

      const membersChanged =
        !existingGroup ||
        existingGroup.name !== groupName ||
        existingGroup.members.length !== verifiedMemberFprs.length ||
        existingGroup.members.some((f, i) => normalizeFpr(f) !== verifiedMemberFprs[i]);
      if (membersChanged) {
        const saved = await tauri.groupUpsert({
          id: groupId,
          name: groupName,
          creator: existingGroup?.creator ?? myFpr,
          members: verifiedMemberFprs,
          createdAt: existingGroup?.createdAt ?? latestEp.createdAt,
        });
        groupsRef.current = [...groupsRef.current.filter((x) => x.id !== saved.id), saved];
        setGroups(groupsRef.current);
        if (!existingGroup) {
          setMessages((m) => ({ ...m, [groupId]: m[groupId] ?? [] }));
        } else if (newlyAdded.length > 0) {
          toast(`群聊「${groupName}」新增 ${newlyAdded.length} 位成员，请在群详情核验指纹`, "info");
        }
      }
      if (latestEp.groupId !== groupId) {
        nextEp = { ...latestEp, groupId };
        epChanged = true;
      }
    }

    if (epChanged) {
      const nextList = roomEndpointsRef.current.map((x) => (x.id === nextEp.id ? nextEp : x));
      endpointManagerRef.current?.updateEndpointMeta(nextEp);
      await persistRoomEndpoints(nextList);
    }
  };

  handleRoomMessageRef.current = async (
    ep: RoomEndpoint,
    from: string,
    _msgId: string,
    blocks: string[],
    _createdAt: number,
    queueId?: string,
  ) => {
    const text = blocks.join("\n\n");
    const latestEp = roomEndpointsRef.current.find((x) => x.id === ep.id) ?? ep;
    const normFrom = normalizeFpr(from);
    const roomId = roomContextId(latestEp);

    let report: ReceiveReport;
    if (latestEp.mode === "group" && latestEp.groupId) {
      report = await receivePasteInternal(text, null, {
        senderFpr: normFrom,
        groupId: latestEp.groupId,
        roomId,
        requireContext: true,
      });
    } else {
      const contact =
        (latestEp.contactId !== null
          ? contactsRef.current.find((c) => c.id === latestEp.contactId)
          : undefined) ?? contactsRef.current.find((c) => normalizeFpr(c.fingerprint) === normFrom);
      report = await receivePasteInternal(text, contact?.id ?? null, {
        senderFpr: normFrom,
        groupId: null,
        roomId,
        requireContext: true,
      });
    }

    // P0-5: 仅在本地可靠落库或确认已去重后才显式 ACK 删除服务端队列项；缺钥/失败绝不 ACK
    if (queueId && report.errors.length === 0 && (report.addedCount > 0 || report.duplicates > 0)) {
      await endpointManagerRef.current?.ack(latestEp.id, [queueId]).catch(() => {});
    } else if (report.errors.length > 0) {
      toast(report.errors[0], "error");
    }
  };

  // ---------- 发送（P1-5 诚实状态 + P1-6 网络自动分块 + P0-3 上下文签名） ----------

  const persistOutgoing = useCallback(
    async (params: {
      contactId: number | null;
      groupId: string | null;
      text: string;
      msgId: string;
      binary: Uint8Array;
      viaRelay: boolean;
      relayTarget: string | null;
      roomEndpointId?: string | null;
    }) => {
      const viaNetwork = params.viaRelay || !!params.roomEndpointId;
      let drafts;
      if (params.roomEndpointId) {
        const ep = roomEndpointsRef.current.find((e) => e.id === params.roomEndpointId);
        const rt = roomRuntimesRef.current[params.roomEndpointId];
        const limits = rt?.limits ?? ep?.limits ?? DEFAULT_NET_LIMITS;
        drafts = splitMessageForNetwork(params.binary, limits, {
          preferredChunkSize: settings.blockSize,
          msgId: params.msgId,
        });
      } else {
        drafts = splitMessage(params.binary, { chunkSize: settings.blockSize, msgId: params.msgId });
      }
      const blockTexts = drafts.map((b) => b.text);
      const msg = await tauri.messageAdd({
        contactId: params.contactId,
        groupId: params.groupId,
        direction: "out",
        body: params.text,
        msgId: params.msgId,
        blocks: blockTexts,
        signatureOk: true,
        // P1-5: 网络发出前先记 "sending"，仅收到服务端 ACK 后才升为 "sent"/"queued"
        status: viaNetwork ? "sending" : "local",
        senderFpr: normalizeFpr(identityRef.current?.fingerprint) || null,
        createdAt: Date.now(),
      });
      const key = params.groupId ?? String(params.contactId);
      setMessages((m) => ({ ...m, [key]: [...(m[key] ?? []), msg] }));

      if (params.roomEndpointId) {
        registerPendingAck(params.msgId, key, msg.id);
        const ok = endpointManagerRef.current?.send(params.roomEndpointId, params.msgId, blockTexts) ?? false;
        if (!ok) {
          settlePendingAck(params.msgId, "failed");
          toast("房间连接不可用，消息发送失败，可点击重试或复制密文块", "error");
        }
      } else if (params.viaRelay && params.relayTarget) {
        registerPendingAck(params.msgId, key, msg.id);
        const ok = relayClientRef.current?.send(params.relayTarget, params.msgId, blockTexts) ?? false;
        if (!ok) {
          settlePendingAck(params.msgId, "failed");
          toast("中继连接不可用，消息发送失败", "error");
        }
      }
      return { viaRelay: viaNetwork, msg };
    },
    [registerPendingAck, setMessageStatusLocal, settlePendingAck, settings.blockSize, toast],
  );

  const sendMessage = useCallback(
    async (contact: Contact, text: string, preferredEndpointId?: string) => {
      if (!contact.publicKey) throw new Error("该联系人还没有公钥，无法加密");
      if (!unlocked || !identityRef.current) throw new Error("私钥未解锁");
      if (identityRevoked(identityRef.current)) throw new Error("本身份已被吊销，无法发送消息");

      const sec = contactSecurity(contact.id);
      if (sec.revoked) {
        throw new Error(`该联系人身份已被吊销（${sec.revoked.reason || "安全吊销"}），禁止发送消息`);
      }

      const boundEp = endpointForContact(contact.id, preferredEndpointId);
      const boundOnline = boundEp ? roomRuntimesRef.current[boundEp.id]?.status === "online" : false;
      const legacyOnline = !boundOnline && relayStatus === "online" && !!contact.fingerprint;
      const myFpr = normalizeFpr(identityRef.current.fingerprint);
      const peerFpr = normalizeFpr(contact.fingerprint);
      const msgId = randomMsgId();
      const roomId = boundOnline && boundEp ? roomContextId(boundEp) : undefined;

      const inspection = inspectKeyMaterial(contact.publicKey);
      if (inspection.kind === "invalid" || inspection.kind === "empty") {
        throw new Error("该联系人的公钥数据无效，无法加密");
      }

      let binary: Uint8Array;
      let sealV2Used = false;
      if (pqRef.current && inspection.kind === "bundle-v2") {
        const seal = sealV2(
          text,
          { fpr: myFpr, keyring: pqRef.current },
          [{ fpr: peerFpr, bundle: inspection.bundle }],
          {
            bundle: buildMyBundle(),
            ctx: { roomId, msgId, recipients: [peerFpr] },
          },
        );
        binary = sealToBytes(seal);
        sealV2Used = true;
      } else {
        const pgpArmor = extractPgpPublicKey(contact.publicKey);
        if (!pgpArmor) throw new Error("无法提取有效的 PGP 公钥");
        const encoded = pgp.encodePgpContext({ text, from: myFpr, roomId, msgId, recipients: [peerFpr] });
        binary = await pgp.encryptFor(encoded, pgpArmor);
      }

      const { viaRelay } = await persistOutgoing({
        contactId: contact.id,
        groupId: null,
        text,
        msgId,
        binary,
        viaRelay: legacyOnline,
        relayTarget: legacyOnline ? peerFpr : null,
        roomEndpointId: boundOnline && boundEp ? boundEp.id : null,
      });

      if (viaRelay) {
        const peerOnline =
          (peerFpr && onlineFprs.includes(peerFpr)) ||
          (boundEp &&
            peerFpr &&
            (roomRuntimesRef.current[boundEp.id]?.onlineFprs.some((f) => normalizeFpr(f) === peerFpr) ?? false));
        if (peerFpr && !peerOnline) {
          toast("对方当前离线，消息将由房间节点保管，上线即送达", "info");
        }
      } else if (!sealV2Used) {
        toast("未连接服务器：已生成密文块，请复制发送给对方", "info");
      }
    },
    [buildMyBundle, contactSecurity, endpointForContact, onlineFprs, persistOutgoing, relayStatus, toast, unlocked],
  );

  const sendGroupMessage = useCallback(
    async (group: Group, text: string) => {
      if (!unlocked || !identityRef.current) throw new Error("私钥未解锁");
      if (identityRevoked(identityRef.current)) throw new Error("本身份已被吊销，无法发送消息");

      const boundEp = roomEndpointsRef.current.find((e) => e.mode === "group" && e.groupId === group.id);
      const boundOnline = boundEp ? roomRuntimesRef.current[boundEp.id]?.status === "online" : false;

      if (boundEp) {
        if (!boundOnline) throw new Error("该群聊房间未连接，请先重连房间节点");
      } else if (relayStatus !== "online") {
        throw new Error("群聊需要连接服务器，请先在设置中连接中继");
      }

      const myFpr = normalizeFpr(identityRef.current.fingerprint);
      const otherFprs = group.members.map((f) => normalizeFpr(f)).filter((fpr) => fpr && fpr !== myFpr);
      if (otherFprs.length === 0) {
        throw new Error("群房间里目前只有你，先复制邀请链接邀请成员加入");
      }

      const pqRecipients: Array<{ fpr: string; bundle: BundleV2 }> = [];
      const pgpArmors: string[] = [];
      const activeRecipientFprs: string[] = [];
      let skippedRevoked = 0;

      for (const fpr of otherFprs) {
        const c = contactsRef.current.find((x) => normalizeFpr(x.fingerprint) === fpr);
        if (!c || !c.publicKey) {
          throw new Error(`成员 ${fpr.slice(0, 8)} 尚无公钥，等待其同步后重试`);
        }
        // P0-4: 群发严格剔除已被吊销的成员
        const sec = contactSecurity(c.id);
        if (sec.revoked) {
          skippedRevoked += 1;
          continue;
        }
        const inspection = inspectKeyMaterial(c.publicKey);
        if (inspection.kind === "invalid" || inspection.kind === "empty") {
          throw new Error(`成员「${c.name}」的密钥束异常，已拒绝群发`);
        }
        activeRecipientFprs.push(fpr);
        if (inspection.kind === "bundle-v2") {
          pqRecipients.push({ fpr, bundle: inspection.bundle });
          pgpArmors.push(inspection.bundle.pgp);
        } else {
          pgpArmors.push(inspection.pgpArmor);
        }
      }

      if (activeRecipientFprs.length === 0) {
        throw new Error("群内所有其他成员均已被吊销，无法发送消息");
      }
      if (skippedRevoked > 0) {
        toast(`已自动剔除 ${skippedRevoked} 位被吊销成员，不会向其加密内容密钥`, "info");
      }

      const msgId = randomMsgId();
      const roomId = boundEp ? roomContextId(boundEp) : `relay-group:${group.id}`;

      let binary: Uint8Array;
      if (pqRef.current && pqRecipients.length === activeRecipientFprs.length) {
        const seal = sealV2(text, { fpr: myFpr, keyring: pqRef.current }, pqRecipients, {
          bundle: buildMyBundle(),
          ctx: { roomId, msgId, recipients: activeRecipientFprs },
        });
        binary = sealToBytes(seal);
      } else if (boundEp) {
        const encoded = pgp.encodePgpContext({
          text,
          from: myFpr,
          roomId,
          msgId,
          recipients: activeRecipientFprs,
        });
        binary = await pgp.encryptForMany(encoded, pgpArmors);
      } else {
        throw new Error("存在成员尚无抗量子密钥束，无法群发");
      }

      await persistOutgoing({
        contactId: null,
        groupId: group.id,
        text,
        msgId,
        binary,
        viaRelay: !boundEp,
        relayTarget: !boundEp ? group.id : null,
        roomEndpointId: boundEp ? boundEp.id : null,
      });
    },
    [buildMyBundle, contactSecurity, persistOutgoing, relayStatus, toast, unlocked],
  );

  const retryMessage = useCallback(
    async (msg: Message) => {
      if (msg.direction !== "out" || !msg.blocks.length) {
        throw new Error("该消息不支持重试发送");
      }
      const key = msg.groupId ?? String(msg.contactId);
      if (msg.groupId) {
        const ep = roomEndpointsRef.current.find((e) => e.mode === "group" && e.groupId === msg.groupId);
        if (ep) {
          if (roomRuntimesRef.current[ep.id]?.status !== "online") throw new Error("群聊房间未连接");
          setMessageStatusLocal(key, msg.id, "sending");
          registerPendingAck(msg.msgId, key, msg.id);
          const ok = endpointManagerRef.current?.send(ep.id, msg.msgId, msg.blocks) ?? false;
          if (!ok) {
            settlePendingAck(msg.msgId, "failed");
            throw new Error("重发失败，连接不可用");
          }
          return;
        }
        if (relayStatus !== "online") throw new Error("中继未连接");
        setMessageStatusLocal(key, msg.id, "sending");
        registerPendingAck(msg.msgId, key, msg.id);
        const ok = relayClientRef.current?.send(msg.groupId, msg.msgId, msg.blocks) ?? false;
        if (!ok) {
          settlePendingAck(msg.msgId, "failed");
          throw new Error("重发失败");
        }
        return;
      }

      if (msg.contactId !== null) {
        const ep = endpointForContact(msg.contactId);
        if (ep && roomRuntimesRef.current[ep.id]?.status === "online") {
          setMessageStatusLocal(key, msg.id, "sending");
          registerPendingAck(msg.msgId, key, msg.id);
          const ok = endpointManagerRef.current?.send(ep.id, msg.msgId, msg.blocks) ?? false;
          if (!ok) {
            settlePendingAck(msg.msgId, "failed");
            throw new Error("重发失败");
          }
          return;
        }
        const c = contactsRef.current.find((x) => x.id === msg.contactId);
        if (relayStatus === "online" && c?.fingerprint) {
          setMessageStatusLocal(key, msg.id, "sending");
          registerPendingAck(msg.msgId, key, msg.id);
          const ok = relayClientRef.current?.send(normalizeFpr(c.fingerprint), msg.msgId, msg.blocks) ?? false;
          if (!ok) {
            settlePendingAck(msg.msgId, "failed");
            throw new Error("重发失败");
          }
          return;
        }
        throw new Error("当前没有可用的在线通道，请先重连或复制密文块手动发送");
      }
    },
    [endpointForContact, registerPendingAck, relayStatus, setMessageStatusLocal, settlePendingAck],
  );

  const clearPartial = useCallback(async (msgId: string) => {
    await tauri.partialDelete(msgId);
    setPartials((ps) => ps.filter((p) => p.msgId !== msgId));
  }, []);

  // ---------- 群组 ----------

  const createGroup = useCallback(
    async (name: string, contactIds: number[]) => {
      if (relayStatus !== "online") throw new Error("创建群组需要连接服务器");
      const members = contactIds
        .map((id) => contactsRef.current.find((c) => c.id === id))
        .filter((c): c is Contact => !!c && !!c.fingerprint)
        .map((c) => normalizeFpr(c.fingerprint));
      if (members.length === 0) throw new Error("请至少选择一位联系人");
      const ok = relayClientRef.current?.groupCreate(name.trim(), members) ?? false;
      if (!ok) throw new Error("连接不可用");
      toast("已发送建群请求", "info");
    },
    [relayStatus, toast],
  );

  const addGroupMember = useCallback(
    async (groupId: string, contactId: number) => {
      if (relayStatus !== "online") throw new Error("邀请成员需要连接服务器");
      const c = contactsRef.current.find((x) => x.id === contactId);
      if (!c?.fingerprint) throw new Error("该联系人没有指纹");
      const ok = relayClientRef.current?.groupAdd(groupId, normalizeFpr(c.fingerprint)) ?? false;
      if (!ok) throw new Error("连接不可用");
    },
    [relayStatus],
  );

  const leaveGroup = useCallback(
    async (groupId: string, opts?: RemoveRoomOptions) => {
      const boundEp = roomEndpointsRef.current.find((e) => e.mode === "group" && e.groupId === groupId);
      if (boundEp) {
        await removeRoomEndpoint(boundEp.id, {
          leaveServer: opts?.leaveServer ?? true,
          deleteHistory: opts?.deleteHistory ?? false,
        });
        return;
      }
      if (relayStatus !== "online") throw new Error("退群需要连接服务器");
      const ok = relayClientRef.current?.groupLeave(groupId) ?? false;
      if (!ok) throw new Error("连接不可用");
    },
    [relayStatus, removeRoomEndpoint],
  );

  const isOnline = useCallback(
    (fpr: string | null | undefined) => {
      const norm = normalizeFpr(fpr);
      if (!norm) return false;
      if (onlineFprs.some((f) => normalizeFpr(f) === norm)) return true;
      for (const rt of Object.values(roomRuntimes)) {
        if (rt.status === "online" && rt.onlineFprs.some((f) => normalizeFpr(f) === norm)) return true;
      }
      return false;
    },
    [onlineFprs, roomRuntimes],
  );

  const cancelFileTransfer = useCallback((fileId: string) => {
    const ctrl = fileAbortersRef.current.get(fileId);
    if (ctrl) {
      ctrl.abort();
      fileAbortersRef.current.delete(fileId);
    }
    updateFileTransfer(fileId, { status: "cancelled", error: "已取消上传" });
  }, [updateFileTransfer]);

  const sendFile = useCallback(
    async (
      target: { contact?: Contact; group?: Group; preferredEndpointId?: string },
      file: File | { name: string; type?: string; data: Blob | Uint8Array },
      opts: { caption?: string; autoDownloadOffline?: boolean } = {},
    ): Promise<{ fileId: string; offlineBlob?: Blob; offlineFileName?: string }> => {
      if (!unlocked || !identityRef.current) throw new Error("私钥未解锁");
      if (identityRevoked(identityRef.current)) throw new Error("本身份已被吊销，无法发送文件");
      const { contact, group, preferredEndpointId } = target;
      if (!contact && !group) throw new Error("未指定文件接收对象");

      const source: Blob | Uint8Array = "data" in file ? file.data : file;
      const safeName = sanitizeFileName(file.name);
      const mime = (file.type || "application/octet-stream").trim() || "application/octet-stream";
      const size = sourceByteLength(source);
      const totalChunks = totalChunksForSize(size, FILE_CHUNK_SIZE);
      const fileId = generateFileId();
      const fileKey = generateFileKey();
      const myFpr = normalizeFpr(identityRef.current.fingerprint);

      // 解析加密目标与网络线路
      let boundEp: RoomEndpoint | undefined;
      let boundOnline = false;
      let legacyOnline = false;
      let relayTarget: string | null = null;
      let roomId: string | undefined;
      let pqRecipients: Array<{ fpr: string; bundle: BundleV2 }> = [];
      let pgpArmors: string[] = [];
      let activeRecipientFprs: string[] = [];

      if (contact) {
        if (!contact.publicKey) throw new Error("该联系人还没有公钥，无法加密文件");
        const sec = contactSecurity(contact.id);
        if (sec.revoked) throw new Error(`该联系人身份已被吊销（${sec.revoked.reason || "安全吊销"}），禁止发送`);
        const inspection = inspectKeyMaterial(contact.publicKey);
        if (inspection.kind === "invalid" || inspection.kind === "empty") {
          throw new Error("该联系人的公钥数据无效，无法加密");
        }
        const peerFpr = normalizeFpr(contact.fingerprint);
        activeRecipientFprs = [peerFpr];
        if (inspection.kind === "bundle-v2") {
          pqRecipients = [{ fpr: peerFpr, bundle: inspection.bundle }];
          pgpArmors = [inspection.bundle.pgp];
        } else {
          pgpArmors = [inspection.pgpArmor];
        }
        boundEp = endpointForContact(contact.id, preferredEndpointId);
        boundOnline = boundEp ? roomRuntimesRef.current[boundEp.id]?.status === "online" : false;
        legacyOnline = !boundOnline && relayStatus === "online" && !!contact.fingerprint;
        relayTarget = legacyOnline ? peerFpr : null;
        roomId = boundOnline && boundEp ? roomContextId(boundEp) : undefined;
      } else if (group) {
        boundEp = roomEndpointsRef.current.find((e) => e.mode === "group" && e.groupId === group.id);
        boundOnline = boundEp ? roomRuntimesRef.current[boundEp.id]?.status === "online" : false;
        if (boundEp) {
          if (!boundOnline) throw new Error("该群聊房间未连接，请先重连房间节点");
        } else if (relayStatus !== "online") {
          throw new Error("群聊发送文件需要连接服务器");
        }
        const otherFprs = group.members.map((f) => normalizeFpr(f)).filter((fpr) => fpr && fpr !== myFpr);
        if (otherFprs.length === 0) throw new Error("群房间里目前只有你，先邀请其他成员加入");
        for (const fpr of otherFprs) {
          const c = contactsRef.current.find((x) => normalizeFpr(x.fingerprint) === fpr);
          if (!c || !c.publicKey) throw new Error(`成员 ${fpr.slice(0, 8)} 尚无公钥，等待其同步后重试`);
          if (contactSecurity(c.id).revoked) continue;
          const inspection = inspectKeyMaterial(c.publicKey);
          if (inspection.kind === "invalid" || inspection.kind === "empty") {
            throw new Error(`成员「${c.name}」密钥束异常，已拒绝发送`);
          }
          activeRecipientFprs.push(fpr);
          if (inspection.kind === "bundle-v2") {
            pqRecipients.push({ fpr, bundle: inspection.bundle });
            pgpArmors.push(inspection.bundle.pgp);
          } else {
            pgpArmors.push(inspection.pgpArmor);
          }
        }
        if (activeRecipientFprs.length === 0) throw new Error("群内无有效可加密成员");
        legacyOnline = !boundEp;
        relayTarget = !boundEp ? group.id : null;
        roomId = boundEp ? roomContextId(boundEp) : `relay-group:${group.id}`;
      }

      const viaNetwork = boundOnline || legacyOnline;
      const netLimits =
        boundOnline && boundEp
          ? (roomRuntimesRef.current[boundEp.id]?.limits ?? boundEp.limits ?? DEFAULT_NET_LIMITS)
          : { maxBlocks: 120, maxBlockBytes: 7800, maxBodyBytes: 900_000, syncMaxBytes: 900_000 };

      const sealPayloadText = async (payloadText: string, packetMsgId: string): Promise<Uint8Array> => {
        if (pqRef.current && pqRecipients.length === activeRecipientFprs.length) {
          const seal = sealV2(payloadText, { fpr: myFpr, keyring: pqRef.current }, pqRecipients, {
            bundle: buildMyBundle(),
            ctx: { roomId, msgId: packetMsgId, recipients: activeRecipientFprs },
          });
          return sealToBytes(seal);
        }
        const encoded = pgp.encodePgpContext({
          text: payloadText,
          from: myFpr,
          roomId,
          msgId: packetMsgId,
          recipients: activeRecipientFprs,
        });
        return pgpArmors.length === 1
          ? pgp.encryptFor(encoded, pgpArmors[0])
          : pgp.encryptForMany(encoded, pgpArmors);
      };

      const abortCtrl = new AbortController();
      fileAbortersRef.current.set(fileId, abortCtrl);
      updateFileTransfer(fileId, {
        initial: {
          fileId,
          name: safeName,
          mime,
          size,
          direction: "out",
          completedChunks: 0,
          totalChunks,
          status: "sending",
          error: null,
        },
      });

      const msgKey = group ? group.id : String(contact!.id);
      let msgRecordId: number | null = null;
      try {
        // 1. 流式计算整文件 SHA-256（恒定 ~256 KB 内存）
        const fileSha256 = await hashSourceStreaming(source, FILE_CHUNK_SIZE);
        if (abortCtrl.signal.aborted) throw new Error("已取消上传");

        const manifest: FileManifestPayload = {
          kind: "pigeon-file-manifest",
          v: 1,
          fileId,
          name: safeName,
          mime,
          size,
          chunkSize: FILE_CHUNK_SIZE,
          totalChunks,
          sha256: fileSha256,
          fileKeyB64: b64(fileKey),
          ...(opts.caption?.trim() ? { caption: opts.caption.trim() } : {}),
        };

        const manifestMsgId = randomMsgId();
        const manifestBinary = await sealPayloadText(JSON.stringify(manifest), manifestMsgId);
        const manifestBlocks = splitMessageForNetwork(manifestBinary, netLimits, {
          preferredChunkSize: NET_FILE_BLOCK_SIZE,
          msgId: manifestMsgId,
        }).map((b) => b.text);

        // 2. 在会话中写入轻量附件消息描述符（不含文件原始字节）
        const descBody = encodeAttachmentMessage({
          fileId,
          name: safeName,
          mime,
          size,
          sha256: fileSha256,
          totalChunks,
          ...(opts.caption?.trim() ? { caption: opts.caption.trim() } : {}),
        });
        const msg = await tauri.messageAdd({
          contactId: contact ? contact.id : null,
          groupId: group ? group.id : null,
          direction: "out",
          body: descBody,
          msgId: manifestMsgId,
          blocks: viaNetwork ? [] : manifestBlocks,
          signatureOk: true,
          status: viaNetwork ? "sending" : "local",
          senderFpr: myFpr,
          createdAt: Date.now(),
        });
        msgRecordId = msg.id;
        setMessages((m) => ({ ...m, [msgKey]: [...(m[msgKey] ?? []), msg] }));

        const sendPacket = async (pktMsgId: string, pktBlocks: string[]) => {
          const ackPromise = new Promise<Message["status"]>((resolve, reject) => {
            const onAbort = () => {
              const w = packetAckWaitersRef.current.get(pktMsgId);
              if (w) {
                clearTimeout(w.timer);
                packetAckWaitersRef.current.delete(pktMsgId);
              }
              reject(new Error("已取消上传"));
            };
            if (abortCtrl.signal.aborted) {
              reject(new Error("已取消上传"));
              return;
            }
            const timer = setTimeout(() => {
              packetAckWaitersRef.current.delete(pktMsgId);
              abortCtrl.signal.removeEventListener("abort", onAbort);
              reject(new Error("等待服务端确认超时，请检查网络后重试"));
            }, 30_000);
            abortCtrl.signal.addEventListener("abort", onAbort, { once: true });
            packetAckWaitersRef.current.set(pktMsgId, {
              resolve: (st) => {
                abortCtrl.signal.removeEventListener("abort", onAbort);
                resolve(st);
              },
              reject: (err) => {
                abortCtrl.signal.removeEventListener("abort", onAbort);
                reject(err);
              },
              timer,
            });
          });

          if (boundOnline && boundEp) {
            const ok = endpointManagerRef.current?.send(boundEp.id, pktMsgId, pktBlocks) ?? false;
            if (!ok) {
              settlePendingAck(pktMsgId, "failed");
              throw new Error("房间连接已断开，文件上传中断");
            }
            await ackPromise;
          } else if (legacyOnline && relayTarget) {
            const ok = relayClientRef.current?.send(relayTarget, pktMsgId, pktBlocks) ?? false;
            if (!ok) {
              settlePendingAck(pktMsgId, "failed");
              throw new Error("中继连接已断开，文件上传中断");
            }
            await ackPromise;
            // 经典中继 30 fps 限速保护
            await new Promise((r) => setTimeout(r, 55));
          }
        };

        if (viaNetwork) {
          await sendPacket(manifestMsgId, manifestBlocks);
        }

        const offlineChunks: Array<{ idx: number; nonceB64: string; ctB64: string }> = [];

        // 3. 逐片 256 KB 流式读取 → 本地保存副本 → AEAD 加密 → 推送网络或打包离线密文
        for (let idx = 0; idx < totalChunks; idx++) {
          if (abortCtrl.signal.aborted) throw new Error("已取消上传");
          const slice = await readSliceBytes(source, idx * FILE_CHUNK_SIZE, FILE_CHUNK_SIZE);
          await tauri.attachmentPutChunk(fileId, idx, bytesToBase64(slice));

          const enc = encryptFileChunk({
            fileKey,
            fileId,
            idx,
            totalChunks,
            fileSha256,
            plaintext: slice,
          });

          if (viaNetwork) {
            const chunkPayload: FileChunkPayload = {
              kind: "pigeon-file-chunk",
              v: 1,
              fileId,
              idx,
              totalChunks,
              nonceB64: enc.nonceB64,
              ctB64: enc.ctB64,
            };
            const chunkMsgId = randomMsgId();
            const chunkBinary = await sealPayloadText(JSON.stringify(chunkPayload), chunkMsgId);
            const chunkBlocks = splitMessageForNetwork(chunkBinary, netLimits, {
              preferredChunkSize: NET_FILE_BLOCK_SIZE,
              msgId: chunkMsgId,
            }).map((b) => b.text);
            await sendPacket(chunkMsgId, chunkBlocks);
          } else {
            offlineChunks.push({ idx, nonceB64: enc.nonceB64, ctB64: enc.ctB64 });
          }

          updateFileTransfer(fileId, { completedChunks: idx + 1, status: "sending" });
        }

        await tauri.attachmentAssemble(fileId, totalChunks);
        updateFileTransfer(fileId, { completedChunks: totalChunks, status: "ready", error: null });

        if (viaNetwork) {
          setMessageStatusLocal(msgKey, msg.id, "sent");
          return { fileId };
        }

        const offlineText = buildOfflineCipherFile(manifestBlocks, offlineChunks);
        const offlineFileName = `${safeName}.pigeon-file`;
        const offlineBlob = new Blob([offlineText], { type: "application/json;charset=utf-8" });
        if (opts.autoDownloadOffline !== false) {
          await saveBinaryBlob(offlineFileName, offlineText, "application/json;charset=utf-8").catch(() => {});
          toast(`已生成加密文件「${offlineFileName}」，发送给对方即可离线解密`, "info");
        }
        return { fileId, offlineBlob, offlineFileName };
      } catch (err) {
        const cancelled = abortCtrl.signal.aborted;
        const msgErr = cancelled ? "已取消上传" : err instanceof Error ? err.message : String(err);
        updateFileTransfer(fileId, { status: cancelled ? "cancelled" : "error", error: msgErr });
        if (msgRecordId !== null) setMessageStatusLocal(msgKey, msgRecordId, "failed");
        await tauri.attachmentDelete(fileId).catch(() => {});
        throw err;
      } finally {
        fileAbortersRef.current.delete(fileId);
      }
    },
    [
      buildMyBundle,
      contactSecurity,
      endpointForContact,
      relayStatus,
      setMessageStatusLocal,
      settlePendingAck,
      toast,
      unlocked,
      updateFileTransfer,
    ],
  );

  const importOfflineEncryptedFile = useCallback(
    async (rawOrFile: File | string, contextContactId: number | null) => {
      if (!unlocked) throw new Error("请先解锁私钥再解密文件");
      const rawText = typeof rawOrFile === "string" ? rawOrFile : await rawOrFile.text();
      const envelope = parseOfflineCipherFile(rawText);

      // 1. 先验签并解析加密清单
      const report = await receivePasteInternal(envelope.manifestBlocks.join("\n\n"), contextContactId);
      if (report.errors.length > 0) {
        throw new Error(report.errors[0]);
      }
      if (report.addedCount === 0 && report.duplicates === 0) {
        throw new Error("未能在加密文件中验证有效的清单签名");
      }

      // 定位刚入库的接收态文件（取最后一个匹配分片总数的清单）
      let targetState: {
        manifest: FileManifestPayload;
        senderFpr: string;
        receivedIndices: Set<number>;
        msgId: number;
        msgKey: string;
        finalizing?: boolean;
      } | null = null;
      for (const st of incomingFilesRef.current.values()) {
        if (st.manifest.totalChunks === envelope.chunks.length) {
          targetState = st;
        }
      }
      if (!targetState) {
        toast("该加密文件此前已导入完成", "info");
        return;
      }

      for (const c of envelope.chunks) {
        await processIncomingFileChunk(targetState, {
          kind: "pigeon-file-chunk",
          v: 1,
          fileId: targetState.manifest.fileId,
          idx: c.idx,
          totalChunks: targetState.manifest.totalChunks,
          nonceB64: c.nonceB64,
          ctB64: c.ctB64,
        });
      }
      toast(`已解密并验证文件「${targetState.manifest.name}」`, "success");
    },
    [processIncomingFileChunk, receivePasteInternal, toast, unlocked],
  );

  // ---------- 设置与彻底清空（P1-13） ----------

  const setSetting = useCallback(async (key: keyof AppSettings, value: number | string | boolean) => {
    await tauri.settingsSet(key, String(value));
    setSettingsState((s) => ({ ...s, [key]: value }) as AppSettings);
  }, []);

  const wipeData = useCallback(async () => {
    lock();
    endpointManagerRef.current = null;
    pendingAddsRef.current.clear();
    try {
      await tauri.secureShredAll();
    } catch {
      await tauri.wipeAll();
    }
    clearAllStoredTokens();
    wipeVerifierRawRef.current = null;
    identityRef.current = null;
    setIdentity(null);
    setWipeProtection({ hasWipePassphrase: false, failedWipeLimit: 0, failedUnlockCount: 0 });
    setSettingsState(DEFAULT_SETTINGS);
    setRelayUrl("");
    toast("已彻底清空全部本地数据、密钥、附件与会话令牌", "success");
  }, [lock, toast]);

  const value: StoreValue = {
    ready,
    demoMode,
    identity,
    unlocked,
    contacts,
    groups,
    messages,
    partials,
    settings,
    view,
    toasts,

    relayUrl,
    relayStatus,
    relayServerName,
    onlineFprs,

    roomEndpoints,
    roomRuntimes,
    probeRoom,
    joinRoomEndpoint,
    removeRoomEndpoint,
    reconnectRoomEndpoint,
    endpointForContact,
    endpointsForContact,
    endpointForGroup,

    pqFpr: pqRef.current ? keyringFingerprint(pqRef.current) : null,
    pqAnchor: pqRef.current ? keyringIdentityAnchor(pqRef.current) : null,
    myOrg: (() => {
      const o = myOrgInfo();
      return o.ok ? { org: o.org!, role: o.role! } : null;
    })(),
    rotateKeys,
    selfRevoke,
    revokeContact,
    createOrg,
    issueCertTo,
    contactSecurity,

    exportFullBackup,
    importFullBackup,

    setView,
    toast,
    refresh,
    createIdentity,
    importIdentityFlow,
    unlock,
    lock,
    changePass,
    wipeProtection,
    setWipePassphrase,
    clearWipePassphrase,
    setFailedWipeLimit,
    fileTransfers,
    sendFile,
    cancelFileTransfer,
    importOfflineEncryptedFile,
    addContactFromKey,
    addContactByFingerprint,
    renameContact,
    setContactVerified,
    deleteContact,
    sendMessage,
    sendGroupMessage,
    retryMessage,
    receivePaste,
    clearPartial,
    connectRelay,
    disconnectRelay,
    isOnline,
    createGroup,
    addGroupMember,
    leaveGroup,
    setSetting,
    wipeData,
  };

  return <StoreCtx.Provider value={value}>{children}</StoreCtx.Provider>;
}
