import React, { useId, useRef, useState } from "react";
import { openExternalUrl } from "../lib/platform";
import { useStore } from "../lib/store";
import type { RoomMode } from "../lib/types";
import {
  PIGEON_GITHUB_OWNER,
  PIGEON_GITHUB_REPO,
  PIGEON_GITHUB_REPO_NAME,
  buildCloudflareCommands,
  buildCloudflareDeployUrl,
  buildRoomEnvPairs,
  buildVercelDeployUrl,
  buildVercelEnvBlock,
  generateRoomSecret,
  sanitizeWorkerName,
  type DeployConfigInput,
  type ParsedRoomInvite,
} from "../lib/roomInvite";
import { Avatar, CopyButton, Field, Icon, Modal } from "./common";
import ServerModal from "./ServerModal";

interface CreateRoomProps {
  onClose: () => void;
  onJoin: (invite: ParsedRoomInvite) => void;
}

function cloudflareScript(config: DeployConfigInput, name: string) {
  // cloudflare 目录已独立内置 core，可直接进入目录安装依赖、先设口令再部署；单引号保护房间名中的 shell 元字符。
  const lines = buildCloudflareCommands({
    ...config,
    roomName: "ROOM_DISPLAY_NAME",
  }).split("\n");
  const deployIdx = lines.findIndex((l) => l.startsWith("npx wrangler deploy"));
  const secretLine = lines.find((l) => l.startsWith("npx wrangler secret put"));
  const quotedName = "'" + name.replaceAll("'", "'\\''") + "'";
  const setupLines = lines.slice(0, deployIdx);
  const publish = lines[deployIdx].replace('"ROOM_NAME:ROOM_DISPLAY_NAME"', () => "ROOM_NAME:" + quotedName);
  return [...setupLines, ...(secretLine ? [secretLine] : []), publish].join(" &&\n");
}

export default function CreateRoomModal({ onClose, onJoin }: CreateRoomProps) {
  const { contacts, createGroup, relayStatus } = useStore();
  const online = relayStatus === "online";
  const id = useId();
  const relayTab = useRef<HTMLButtonElement>(null);
  const deployTab = useRef<HTMLButtonElement>(null);
  // 无论私人中继是否已连接，始终默认显示「私人中继群聊（推荐）」
  const [tab, setTab] = useState<"relay" | "deploy">("relay");
  const [name, setName] = useState("");
  const [selected, setSelected] = useState<Set<number>>(new Set());
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [showServer, setShowServer] = useState(false);

  const candidates = tab === "relay" ? contacts.filter((c) => c.fingerprint) : [];
  const canCreate = tab === "relay" && !busy && online && !!name.trim() && selected.size > 0;

  function selectTab(next: "relay" | "deploy") {
    if (busy) return;
    setTab(next);
    const target = next === "relay" ? relayTab : deployTab;
    target.current?.focus();
  }

  function handleTabKey(event: React.KeyboardEvent) {
    if (event.key === "Home") selectTab("relay");
    else if (event.key === "End") selectTab("deploy");
    else if (event.key === "ArrowLeft" || event.key === "ArrowRight") selectTab(tab === "relay" ? "deploy" : "relay");
    else return;
    event.preventDefault();
  }

  function toggle(contactId: number) {
    setSelected((s) => {
      const next = new Set(s);
      if (next.has(contactId)) next.delete(contactId);
      else next.add(contactId);
      return next;
    });
  }

  async function submit() {
    if (!canCreate) return;
    setError("");
    setBusy(true);
    try {
      await createGroup(name.trim(), [...selected]);
      onClose();
    } catch (e) {
      setError(String(e).replace(/^Error:\s*/, ""));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal title="新建房间" onClose={onClose} dismissible={!busy} width={620}>
      <div className="tabs mb-4" role="tablist" aria-label="创建方式" onKeyDown={handleTabKey}>
        <button
          ref={relayTab}
          type="button"
          role="tab"
          id={`${id}-relay-tab`}
          aria-controls={`${id}-relay`}
          aria-selected={tab === "relay"}
          tabIndex={tab === "relay" ? 0 : -1}
          className="flex items-center justify-center gap-1.5"
          title={online ? "私人中继已连接" : undefined}
          disabled={busy}
          onClick={() => selectTab("relay")}
        >
          <Icon name="users" size={17} />私人中继群聊（推荐）
          {online && <span className="dot" data-status="online" aria-hidden="true" />}
        </button>
        <button
          ref={deployTab}
          type="button"
          role="tab"
          id={`${id}-deploy-tab`}
          aria-controls={`${id}-deploy`}
          aria-selected={tab === "deploy"}
          tabIndex={tab === "deploy" ? 0 : -1}
          className="flex items-center justify-center gap-1.5"
          disabled={busy}
          onClick={() => selectTab("deploy")}
        >
          <Icon name="cloud" size={17} />独立单房间（进阶高隔离）
        </button>
      </div>

      <div role="tabpanel" id={`${id}-relay`} aria-labelledby={`${id}-relay-tab`} hidden={tab !== "relay"}>
        <form
          className="flex flex-col gap-4"
          onSubmit={(event) => {
            event.preventDefault();
            void submit();
          }}
        >
          {online ? (
            <p className="hint">勾选联系人即可建群。同一个私人中继可以创建无限多个群聊。</p>
          ) : (
            <div className="rounded-lg bg-linen px-4 py-3 text-[13px] leading-6 text-body">
              <p>
                {relayStatus === "connecting" ? "正在连接私人中继。" : "先部署或连上 1 个 Cloudflare Workers 私人中继，就能无限建群与私聊。"}
              </p>
              <div className="mt-2 flex flex-wrap items-center gap-2">
                <button type="button" className="button primary" aria-haspopup="dialog" disabled={busy} onClick={() => setShowServer(true)}>
                  <Icon name="cloud" size={16} />部署 / 连接私人中继（推荐）
                </button>
                <button type="button" className="quiet-action text-clay" disabled={busy} onClick={() => selectTab("deploy")}>
                  改用进阶「独立单房间」（1 个 Worker = 1 个高隔离房间）
                </button>
              </div>
            </div>
          )}
          <Field label="群名称">
            <input
              className="input"
              value={name}
              disabled={busy}
              onChange={(e) => setName(e.target.value)}
              placeholder="例如：项目协作"
            />
          </Field>
          <div>
            <span id={`${id}-members`} aria-live="polite" className="mb-1.5 block text-[13px] font-medium text-body">
              选择成员（{selected.size} 人）
            </span>
            {candidates.length === 0 ? (
              <p className="rounded-lg bg-linen px-3 py-4 text-center text-[13px] text-muted">
                还没有带指纹的联系人，请先添加联系人
              </p>
            ) : (
              <div role="group" aria-labelledby={`${id}-members`} className="max-h-52 overflow-y-auto rounded-lg ring-1 ring-line">
                {candidates.map((c) => (
                  <button
                    key={c.id}
                    type="button"
                    className="flex w-full items-center gap-2.5 px-3 py-2 text-left hover:bg-linen focus-visible:-outline-offset-2"
                    disabled={busy}
                    aria-pressed={selected.has(c.id)}
                    onClick={() => toggle(c.id)}
                  >
                    <Avatar name={c.name} size={30} />
                    <span className="min-w-0 flex-1 truncate text-[13px] text-ink">{c.name}</span>
                    <span
                      className={
                        "flex h-4 w-4 items-center justify-center rounded border " +
                        (selected.has(c.id) ? "border-clay bg-clay text-white" : "border-line")
                      }
                    >
                      {selected.has(c.id) && <Icon name="check" size={10} />}
                    </span>
                  </button>
                ))}
              </div>
            )}
          </div>
          {error && <p className="error" role="alert">{error}</p>}
          <button type="submit" className="button primary" disabled={!canCreate}>
            {busy ? "创建中…" : "创建群组"}
          </button>
        </form>
      </div>

      <div role="tabpanel" id={`${id}-deploy`} aria-labelledby={`${id}-deploy-tab`} hidden={tab !== "deploy"}>
        <IndependentRoom active={tab === "deploy"} onJoin={onJoin} />
      </div>
      {showServer && <ServerModal onClose={() => setShowServer(false)} />}
    </Modal>
  );
}

function IndependentRoom({ active, onJoin }: { active: boolean; onJoin: CreateRoomProps["onJoin"] }) {
  const { identity, toast } = useStore();
  const [mode, setMode] = useState<RoomMode>("dm");
  const [roomName, setRoomName] = useState("");
  const [secret, setSecret] = useState(() => generateRoomSecret());
  // 全中文名称会得到同一个默认前缀，每次新建使用独立后缀。
  const [workerId] = useState(() => crypto.getRandomValues(new Uint32Array(1))[0].toString(16));
  const [restricted, setRestricted] = useState(false);
  const [joinApproval, setJoinApproval] = useState(true);
  const [pinOwner, setPinOwner] = useState(false);
  const [guests, setGuests] = useState("");
  const [platform, setPlatform] = useState<"cloudflare" | "vercel">("cloudflare");

  // 保留表单状态，隐藏时让弹窗把初始焦点交给群名称。
  if (!active) return null;

  const cloudflare = platform === "cloudflare";
  const fingerprints = guests
    .split(/[,，;；\n]/)
    .map((item) => item.replace(/\s+/g, "").toLowerCase())
    .filter(Boolean);
  const invalidFpr = restricted && fingerprints.some((fpr) => !/^(?:[0-9a-f]{40}|[0-9a-f]{64})$/.test(fpr));
  const allowedFprs = restricted && identity ? [identity.fingerprint, ...fingerprints] : [];
  const adminFprs = mode === "group" && pinOwner && identity ? [identity.fingerprint] : [];
  const workerName = sanitizeWorkerName(roomName, mode).replace(/-+$/, "") + "-" + workerId;
  const config = { mode, roomName, secret, allowedFprs, joinApproval: mode === "group" && joinApproval, adminFprs, workerName };
  const name = buildRoomEnvPairs(config).find((item) => item.key === "ROOM_NAME")!.value;
  const envBlock = buildVercelEnvBlock(config);
  const cliSnippet = cloudflareScript(config, name);
  const deployUrl = cloudflare
    ? buildCloudflareDeployUrl()
    : buildVercelDeployUrl({
        projectName: workerName,
        restricted: allowedFprs.length > 0,
        joinApproval: mode === "group" && joinApproval,
        adminFprs: adminFprs.length > 0,
      });

  async function launchUrl(url: string, label: string) {
    try {
      await openExternalUrl(url);
    } catch {
      toast(`无法自动打开${label}，请复制链接在浏览器中打开`, "error");
    }
  }

  return (
    <div className="flex flex-col gap-4">
      <p className="hint text-balance">
        进阶选项：1 个 Cloudflare / Vercel 部署 = 1 个物理隔离房间（支持群聊管理员审批、用完即删）。常规多群聊与私聊推荐使用「私人中继」。
      </p>
      {/* 第 1 步：打开仓库并点亮 Star */}
      <section className="deploy-step">
        <div className="deploy-step-head">
          <span className="deploy-step-num" aria-hidden="true">1</span>
          <h3>查看密鸽 GitHub 仓库（可选）</h3>
        </div>
        <p className="text-[13px] leading-6 text-body">
          每次部署都会创建一个独立的加密房间。你可以到仓库查看代码，或点击右上角的 <strong>Star</strong> 支持项目。
        </p>
        <div className="mt-3 flex flex-wrap items-center gap-2">
          <button
            type="button"
            className="button secondary"
            onClick={() => launchUrl(PIGEON_GITHUB_REPO, "GitHub 仓库")}
          >
            <Icon name="star" size={16} />
            打开 GitHub 仓库
            <Icon name="externalLink" size={14} />
          </button>
          <CopyButton
            text={PIGEON_GITHUB_REPO}
            label={`${PIGEON_GITHUB_OWNER}/${PIGEON_GITHUB_REPO_NAME}`}
            title="复制 GitHub 仓库地址"
          />
        </div>
      </section>

      {/* 第 2 步：配置房间参数与高熵口令 */}
      <section className="deploy-step flex flex-col gap-3.5">
        <div className="deploy-step-head mb-0">
          <span className="deploy-step-num" aria-hidden="true">2</span>
          <h3>准备房间参数与加入口令</h3>
        </div>
        <div className="switcher" role="group" aria-label="房间类型">
          <button type="button" aria-pressed={mode === "dm"} onClick={() => setMode("dm")}>
            <Icon name="lock" size={16} />私聊
          </button>
          <button type="button" aria-pressed={mode === "group"} onClick={() => setMode("group")}>
            <Icon name="users" size={17} />群聊
          </button>
        </div>
        <p className="hint -mt-2">{mode === "dm" ? "仅限 2 人，第二位成员加入后自动锁房。" : "群聊默认最多可加入 128 人。"}</p>
        <Field label="房间名称">
          <input
            className="input"
            value={roomName}
            maxLength={64}
            placeholder={mode === "dm" ? "密鸽私聊" : "密鸽群聊"}
            onChange={(event) => setRoomName(event.target.value)}
          />
        </Field>
        <div>
          <div className="flex items-center justify-between gap-2">
            <span className="field-label">房间口令 <code>ROOM_SECRET</code></span>
            <button type="button" className="quiet-action" onClick={() => setSecret(generateRoomSecret())}>
              <Icon name="refresh" size={14} />重新生成
            </button>
          </div>
          <div className="secret-line" role="group" aria-label="房间口令">
            <code>{secret}</code>
            <CopyButton iconOnly text={secret} title="复制房间口令" />
          </div>
        </div>
        {mode === "group" && (
          <div className="flex flex-col gap-2">
            <label className="flex cursor-pointer items-center gap-2 text-[13px]">
              <input type="checkbox" checked={joinApproval} onChange={(event) => setJoinApproval(event.target.checked)} />
              开启群聊管理员审批入群（推荐）
            </label>
            <label className="flex cursor-pointer items-center gap-2 text-[13px]">
              <input type="checkbox" checked={pinOwner} onChange={(event) => setPinOwner(event.target.checked)} />
              将我的指纹设为固定群主（留空则首位加入者自动成为群主）
            </label>
          </div>
        )}
        <label className="flex cursor-pointer items-center gap-2 text-[13px]">
          <input type="checkbox" checked={restricted} onChange={(event) => setRestricted(event.target.checked)} />
          将本机 PGP 指纹加入白名单（ALLOWED_FPRS）
        </label>
        {restricted && (
          <Field label="其他成员的 PGP 指纹" hint="仅允许名单中的身份加入。留空时只有本机身份能加入。">
            <textarea
              className="input resize-none font-mono"
              value={guests}
              placeholder="每行一条，或用逗号分隔"
              onChange={(event) => setGuests(event.target.value)}
            />
          </Field>
        )}
      </section>

      {/* 第 3 步：一键部署到 Cloudflare Workers 或 Vercel */}
      <section className="deploy-step flex flex-col gap-3">
        <div className="deploy-step-head mb-0">
          <span className="deploy-step-num" aria-hidden="true">3</span>
          <h3>选择平台，一键部署房间</h3>
        </div>
        <div className="tabs" role="group" aria-label="部署平台">
          <button type="button" aria-pressed={cloudflare} onClick={() => setPlatform("cloudflare")}>
            Cloudflare Workers（推荐）
          </button>
          <button type="button" aria-pressed={!cloudflare} onClick={() => setPlatform("vercel")}>
            Vercel
          </button>
        </div>
        {invalidFpr ? (
          <p className="error" role="alert">请检查白名单，每条指纹应含 40 或 64 位十六进制字符。</p>
        ) : (
          <>
            <p className="text-[13px] leading-6 text-body">
              {cloudflare ? (
                <>
                  点击下方按钮跳到 Cloudflare 官方部署页，自动克隆独立的 <code>pigeon-room/cloudflare</code> 仓库并创建 Worker（内置 SQLite Durable Object 与 WebSocket 实时推送，零外置数据库）。部署完成后在 Worker 的 <strong>Settings → Variables and Secrets</strong> 填入下方环境变量并将 <code>ROOM_SECRET</code> 设为加密 Secret。
                </>
              ) : (
                <>
                  点击下方按钮跳到 Vercel 官方克隆页，按提示填入下方环境变量并绑定一个免费的 <strong>Upstash Redis / Vercel KV</strong>（<code>UPSTASH_REDIS_REST_URL</code> 与 <code>UPSTASH_REDIS_REST_TOKEN</code>，再设一个 <code>REDIS_KEY_PREFIX</code> 隔离房间键空间），部署后即可通过 HTTP 自适应同步收发。
                </>
              )}
            </p>
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                className="button primary"
                onClick={() => launchUrl(deployUrl, cloudflare ? "Cloudflare 一键部署页" : "Vercel 一键部署页")}
              >
                <Icon name="cloud" size={16} />
                {cloudflare ? "一键部署到 Cloudflare Workers" : "一键部署到 Vercel"}
                <Icon name="externalLink" size={14} />
              </button>
              <CopyButton text={deployUrl} label="复制部署链接" />
            </div>
            <div className="code-pane">
              <div className="flex items-center justify-between gap-2">
                <span className="flex items-center gap-2 text-xs text-body">
                  <Icon name="key" size={15} />需填入的房间变量
                </span>
                <CopyButton text={envBlock} label="复制全部" />
              </div>
              <pre>{envBlock}</pre>
            </div>
            {cloudflare && (
              <details className="deploy-details">
                <summary>进阶：本地命令行（Wrangler CLI）部署命令</summary>
                <div className="code-pane mt-2">
                  <div className="flex items-center justify-between gap-2">
                    <span className="flex items-center gap-2 text-xs text-body">
                      <Icon name="terminal" size={15} />Wrangler 命令
                    </span>
                    <CopyButton text={cliSnippet} label="复制命令" />
                  </div>
                  <pre>{cliSnippet}</pre>
                </div>
              </details>
            )}
          </>
        )}
      </section>

      {!invalidFpr && (
        <button type="button" className="button primary" onClick={() => onJoin({ url: "", name, secret })}>
          <Icon name="link" size={16} />第 4 步：部署好了，立即加入此房间
        </button>
      )}
    </div>
  );
}
