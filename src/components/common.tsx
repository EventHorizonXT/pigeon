// 通用小组件：图标、头像、复制按钮、弹窗、吐司
import React, { useEffect, useId, useLayoutEffect, useRef, useState } from "react";
import { mountPigeon } from "../icons/pigeon";
import type { RoomTransport } from "../lib/types";
import { copyText } from "../lib/platform";
import { useStore } from "../lib/store";
import { BACK_PRIORITY, useBackHandler, type BackPriority } from "../lib/backNavigation";

// ---------- 图标（内联 SVG，线性风格） ----------

const paths: Record<string, React.ReactNode> = {
  globe: <><circle cx="12" cy="12" r="9" /><ellipse cx="12" cy="12" rx="4" ry="9" /><path d="M3 12h18" /></>,
  link: <path d="M10 14a4 4 0 0 0 6 0l4-4a4.25 4.25 0 0 0-6-6l-2 2m2 4a4 4 0 0 0-6 0l-4 4a4.25 4.25 0 0 0 6 6l2-2" />,
  cloud: <path d="M7 19a5 5 0 0 1-1-9.9A6.5 6.5 0 0 1 18.7 11a4 4 0 0 1-.7 8z" />,
  terminal: <><rect x="2" y="4" width="20" height="16" rx="3" /><path d="m6 9 3 3-3 3m6 0h5" /></>,
  arrowLeft: <path d="M20 12H4m7-7-7 7 7 7" />,
  refresh: <path d="M20 10a8 8 0 0 0-14-4L3 9m0-6v6h6m-5 5a8 8 0 0 0 14 4l3-3m0 6v-6h-6" />,
  rotateCw: <><path d="M21 12a9 9 0 1 1-3-6.7L21 8" /><path d="M21 3v5h-5" /></>,
  users: <><circle cx="9" cy="8" r="3.5" /><path d="M2 20v-1a5 5 0 0 1 5-5h4a5 5 0 0 1 5 5v1m0-15a3.5 3.5 0 0 1 0 6.5m2 3a5 5 0 0 1 4 5.5" /></>,
  more: <path d="M5 12h.1m6.9 0h.1m6.9 0h.1" strokeWidth="3.3" />,
  verified: <path d="M12 2 20 6v6c0 5-3.5 8.5-8 10-4.5-1.5-8-5-8-10V6zM8.5 12l2.5 2.5 4.5-5" />,
  mail: <><rect x="2" y="5" width="20" height="14" rx="2" /><path d="m3 6 9 7 9-7" /></>,
  edit: <path d="m4 15 12-12 5 5L9 20l-6 1zM13 6l5 5" />,
  send: <path d="M3 20.5 21 12 3 3.5 3 10l12 2-12 2z" />,
  paste: (
    <>
      <rect x="6" y="4" width="12" height="16" rx="2" />
      <path d="M9 4a3 3 0 0 1 6 0M9 10h6M9 14h6" />
    </>
  ),
  copy: (
    <>
      <rect x="8" y="8" width="12" height="12" rx="2" />
      <path d="M16 8V6a2 2 0 0 0-2-2H6a2 2 0 0 0-2 2v8a2 2 0 0 0 2 2h2" />
    </>
  ),
  settings: (
    <>
      <circle cx="12" cy="12" r="3" />
      <path d="m10 2-.6 2.4-2.1 1.2-2.4-.7-2 3.5 1.8 1.8v3.6l-1.8 1.8 2 3.5 2.4-.7 2.1 1.2L10 22h4l.6-2.4 2.1-1.2 2.4.7 2-3.5-1.8-1.8v-3.6l1.8-1.8-2-3.5-2.4.7-2.1-1.2L14 2z" />
    </>
  ),
  userPlus: (
    <>
      <circle cx="9" cy="8" r="4" />
      <path d="M2 21c0-4 3-6 7-6s7 2 7 6M19 8v6M16 11h6" />
    </>
  ),
  lock: (
    <>
      <rect x="5" y="11" width="14" height="9" rx="2" />
      <path d="M8 11V8a4 4 0 0 1 8 0v3" />
    </>
  ),
  unlock: (
    <>
      <rect x="5" y="11" width="14" height="9" rx="2" />
      <path d="M8 11V8a4 4 0 0 1 7.8-1.3" />
    </>
  ),
  check: <path d="M4 12.5 9.5 18 20 6.5" />,
  shield: <path d="M12 2 20 6v6c0 5-3.5 8.5-8 10-4.5-1.5-8-5-8-10V6z" />,
  chevronDown: <path d="m6 9 6 6 6-6" />,
  trash: <path d="M4 7h16M9 7V4h6v3m-9 0 1 13h10l1-13M10 11v5M14 11v5" />,
  x: <path d="M6 6l12 12M18 6 6 18" />,
  key: (
    <>
      <circle cx="8" cy="15" r="4" />
      <path d="m11 12 9-9m-4 4 3 3" />
    </>
  ),
  download: <path d="M12 3v12m0 0 4-4m-4 4-4-4M4 21h16" />,
  search: (
    <>
      <circle cx="11" cy="11" r="7" />
      <path d="m20 20-3.5-3.5" />
    </>
  ),
  inbox: (
    <>
      <path d="M22 12h-6l-2 3h-4l-2-3H2" />
      <path d="M5.5 5.1 2 12v6a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2v-6l-3.5-6.9A2 2 0 0 0 16.7 4H7.3a2 2 0 0 0-1.8 1.1z" />
    </>
  ),
  alert: (
    <>
      <circle cx="12" cy="12" r="9" />
      <path d="M12 8v4M12 16h.01" />
    </>
  ),
  star: <path d="m12 3 2.8 5.7 6.2.9-4.5 4.4 1.1 6.2L12 17.3 6.4 20.2l1.1-6.2L3 9.6l6.2-.9z" />,
  externalLink: <path d="M14 4h6v6M10 14 20 4M18 13v6a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6" />,
  paperclip: <path d="m21.4 11.1-9.2 9.2a6 6 0 0 1-8.5-8.5l9.2-9.2a4 4 0 0 1 5.7 5.7l-9.2 9.2a2 2 0 0 1-2.8-2.8l8.5-8.5" />,
  file: (
    <>
      <path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z" />
      <path d="M14 2v6h6" />
    </>
  ),
  image: (
    <>
      <rect x="3" y="4" width="18" height="16" rx="2" />
      <circle cx="8.5" cy="9.5" r="1.5" />
      <path d="m21 15-5-5L5 20" />
    </>
  ),
  upload: <path d="M12 16V4m0 0-4 4m4-4 4 4M4 20h16" />,
  eye: (
    <>
      <path d="M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12z" />
      <circle cx="12" cy="12" r="3" />
    </>
  ),
  eyeOff: (
    <>
      <path d="M10.7 5.1A10.9 10.9 0 0 1 12 5c6.4 0 10 7 10 7a17.4 17.4 0 0 1-4.1 5M6.6 6.6A17.7 17.7 0 0 0 2 12s3.6 7 10 7a10.4 10.4 0 0 0 5.4-1.5" />
      <path d="M3 3l18 18" />
    </>
  ),
};

export function Icon({ name, size = 18, className = "" }: { name: keyof typeof paths | string; size?: number; className?: string }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.8"
      strokeLinecap="round"
      strokeLinejoin="round"
      className={className}
      aria-hidden
    >
      {paths[name] ?? null}
    </svg>
  );
}

// 装饰图标随指针探头，不占用键盘焦点。
export function PigeonIcon({ className = "" }: { className?: string }) {
  const host = useRef<HTMLSpanElement>(null);
  const id = useId();
  useLayoutEffect(() => mountPigeon(host.current!, id), [id]);
  return <span className={`pigeon-icon ${className}`} ref={host} aria-hidden="true" />;
}

const avatarTones = ["#eedacb", "#e7dce6", "#dce6d2", "#e8dfc8", "#dbe4ed", "#f1d8d3"];

export function Avatar({ name, size = 40, group = false }: { name: string; size?: number; group?: boolean }) {
  let hash = 0;
  for (const char of name) hash = (hash * 31 + char.charCodeAt(0)) >>> 0;
  return (
    <span
      className="avatar"
      aria-hidden="true"
      style={{ width: size, height: size, backgroundColor: avatarTones[hash % avatarTones.length], fontSize: size * 0.43 }}
    >
      {group ? <Icon name="users" size={Math.round(size * 0.53)} /> : [...name.trim()][0] ?? "?"}
    </span>
  );
}

export function BackButton({ always = false }: { always?: boolean }) {
  const { setView } = useStore();
  return (
    <button className={"icon-button " + (always ? "" : "mobile-back")} aria-label="返回会话列表" onClick={() => setView(null)}>
      <Icon name="arrowLeft" size={20} />
    </button>
  );
}

export const roomStatusLabel = {
  online: "已连接",
  connecting: "连接中",
  disconnected: "未连接",
  pending_approval: "待审批",
  error: "连接失败",
};

export function transportLabel(transport: RoomTransport) {
  return transport === "ws" ? "Cloudflare 实时节点" : "Vercel 同步节点";
}

export function CopyButton({
  text, label, className = "", iconOnly = false, title, icon = "copy",
}: {
  text: string | (() => string);
  label?: string;
  className?: string;
  iconOnly?: boolean;
  title?: string;
  icon?: string;
}) {
  const [done, setDone] = useState(false);
  const { toast } = useStore();
  const timer = useRef<number>();
  useEffect(() => () => window.clearTimeout(timer.current), []);
  return (
    <button
      type="button"
      title={title ?? label}
      aria-label={done ? "已复制" : label ?? title}
      className={"copy-button " + className}
      data-copied={done}
      onClick={async (event) => {
        event.stopPropagation();
        try {
          await copyText(typeof text === "function" ? text() : text);
          setDone(true);
          window.clearTimeout(timer.current);
          timer.current = window.setTimeout(() => setDone(false), 1600);
        } catch {
          toast("复制失败，请检查剪贴板权限后重试", "error");
        }
      }}
    >
      <Icon name={done ? "check" : icon} size={iconOnly ? 17 : 15} />
      {!iconOnly && <span aria-live="polite">{done ? "已复制" : label}</span>}
    </button>
  );
}

interface ModalProps {
  title: string;
  onClose: () => void;
  children: React.ReactNode;
  width?: number;
  drawer?: boolean;
  dismissible?: boolean;
  backPriority?: BackPriority;
}

export function Modal({ title, onClose, children, width = 480, drawer = false, dismissible = true, backPriority }: ModalProps) {
  const ref = useRef<HTMLDialogElement>(null);
  const backdropPress = useRef(false);
  const titleId = useId();
  useBackHandler(true, () => {
    if (dismissible) onClose();
  }, {
    priority: backPriority ?? (drawer ? BACK_PRIORITY.DRAWER : BACK_PRIORITY.MODAL),
    dismissible,
  });
  // 只在挂载时打开并定位焦点。输入和连接状态更新都可能重新创建 onClose。
  useLayoutEffect(() => {
    const dialog = ref.current;
    if (!dialog) return;
    const trigger = document.activeElement;
    const hasNativeModal = typeof dialog.showModal === "function";
    if (hasNativeModal) {
      if (!dialog.open) dialog.showModal();
    } else {
      dialog.setAttribute("open", "");
    }
    const first = dialog.querySelector<HTMLElement>("input:not(:disabled):not([type=checkbox]),textarea:not(:disabled)");
    if (first && !window.matchMedia?.("(pointer: coarse)").matches
        && first.getBoundingClientRect().bottom <= dialog.getBoundingClientRect().bottom) {
      first.focus({ preventScroll: true });
    } else if (!hasNativeModal) {
      dialog.querySelector("button")?.focus();
    }
    return () => {
      if (hasNativeModal && typeof dialog.close === "function" && dialog.open) {
        dialog.close();
      } else {
        dialog.removeAttribute("open");
        if (trigger instanceof HTMLElement) trigger.focus({ preventScroll: true });
      }
    };
  }, []);

  return (
    <dialog
      className={drawer ? "overlay drawer" : "overlay"}
      ref={ref}
      aria-labelledby={titleId}
      onCancel={(event) => {
        event.preventDefault();
        event.stopPropagation();
        if (dismissible) onClose();
      }}
      onKeyDown={(event) => {
        if (event.key !== "Escape" || typeof event.currentTarget.showModal === "function") return;
        event.preventDefault();
        event.stopPropagation();
        if (dismissible) onClose();
      }}
      onPointerDown={(event) => { backdropPress.current = event.target === event.currentTarget; }}
      onClick={(event) => {
        if (backdropPress.current && dismissible && event.target === event.currentTarget) onClose();
        backdropPress.current = false;
      }}
    >
      <div className="sheet" style={{ maxWidth: width }}>
        <header className="sheet-heading">
          <h2 id={titleId}>{title}</h2>
          <button type="button" className="icon-button" aria-label="关闭" disabled={!dismissible} onClick={onClose}>
            <Icon name="x" />
          </button>
        </header>
        {drawer ? children : <div className="sheet-body">{children}</div>}
      </div>
      <Toasts inDialog />
    </dialog>
  );
}

export function ConfirmDialog({ title, description, action, onConfirm, onClose }: {
  title: string;
  description: string;
  action: string;
  onConfirm: () => Promise<void>;
  onClose: () => void;
}) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  async function confirm() {
    if (busy) return;
    setBusy(true);
    setError("");
    try {
      await onConfirm();
      onClose();
    } catch (err) {
      setError(String(err).replace(/^Error:\s*/, ""));
      setBusy(false);
    }
  }
  return (
    <Modal title={title} onClose={onClose} dismissible={!busy} width={408}>
      <p className="text-sm leading-6 text-body">{description}</p>
      {error && <p className="error mt-3" role="alert">{error}</p>}
      <div className="button-row mt-5">
        <button className="button secondary" onClick={onClose} disabled={busy}>取消</button>
        <button className="button destructive" onClick={confirm} disabled={busy}>{busy ? "处理中…" : action}</button>
      </div>
    </Modal>
  );
}

export function Toasts({ inDialog = false }: { inDialog?: boolean }) {
  const { toasts } = useStore();
  const initialId = useRef(inDialog ? toasts[toasts.length - 1]?.id ?? 0 : 0);
  const latest = toasts[toasts.length - 1];
  return (
    <div className="toasts" role="status" aria-live="polite">
      {latest && latest.id > initialId.current && (
        <div key={latest.id} data-kind={latest.kind}>
          <Icon name={latest.kind === "error" ? "alert" : latest.kind === "success" ? "check" : "mail"} size={16} />
          {latest.text}
        </div>
      )}
    </div>
  );
}

export function Field({ label, children, hint }: { label: string; children: React.ReactNode; hint?: string }) {
  return (
    <label className="field">
      <span>{label}</span>
      {children}
      {hint && <span className="hint">{hint}</span>}
    </label>
  );
}

export const inputCls = "input";
export const primaryBtnCls = "button primary";
export const secondaryBtnCls = "button secondary";
