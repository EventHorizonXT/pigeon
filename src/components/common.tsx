// 通用小组件：图标、头像、复制按钮、开关、加载器、弹窗、确认框、上下文菜单、吐司
import React, { useCallback, useEffect, useId, useLayoutEffect, useMemo, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { mountPigeon } from "../icons/pigeon";
import type { RoomTransport } from "../lib/types";
import { copyText } from "../lib/platform";
import { useStore, type Toast } from "../lib/store";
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
  user: (
    <>
      <circle cx="12" cy="8" r="4" />
      <path d="M4 21c0-4 3.6-6.5 8-6.5s8 2.5 8 6.5" />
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
  checkDouble: <><path d="m2 12.5 5 5 9-10" /><path d="m9.5 15 2.5 2.5 10-11" /></>,
  shield: <path d="M12 2 20 6v6c0 5-3.5 8.5-8 10-4.5-1.5-8-5-8-10V6z" />,
  chevronUp: <path d="m18 15-6-6-6 6" />,
  chevronDown: <path d="m6 9 6 6 6-6" />,
  trash: <path d="M4 7h16M9 7V4h6v3m-9 0 1 13h10l1-13M10 11v5M14 11v5" />,
  x: <path d="M6 6l12 12M18 6 6 18" />,
  plus: <path d="M12 5v14M5 12h14" />,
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
  info: (
    <>
      <circle cx="12" cy="12" r="9" />
      <path d="M12 16v-4M12 8h.01" />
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
  sidebar: (
    <>
      <rect x="3" y="4" width="18" height="16" rx="2.5" />
      <path d="M9 4v16" />
    </>
  ),
  devices: (
    <>
      <rect x="3" y="5" width="13" height="10" rx="2" />
      <path d="M6 19h7" />
      <rect x="15" y="10" width="6" height="10" rx="1.5" />
    </>
  ),
  sliders: (
    <>
      <path d="M4 7h16M4 17h16" />
      <circle cx="9" cy="7" r="2.2" />
      <circle cx="15" cy="17" r="2.2" />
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

export function Spinner({ className = "" }: { className?: string }) {
  return <span className={`spinner ${className}`.trim()} aria-hidden="true" />;
}

// 装饰图标随指针探头，不占用键盘焦点。
export function PigeonIcon({ className = "" }: { className?: string }) {
  const host = useRef<HTMLSpanElement>(null);
  const id = useId();
  useLayoutEffect(() => mountPigeon(host.current!, id), [id]);
  return <span className={`pigeon-icon ${className}`} ref={host} aria-hidden="true" />;
}

const avatarVars = [
  "var(--avatar-1)",
  "var(--avatar-2)",
  "var(--avatar-3)",
  "var(--avatar-4)",
  "var(--avatar-5)",
  "var(--avatar-6)",
];

export function Avatar({ name, size = 40, group = false }: { name: string; size?: number; group?: boolean }) {
  let hash = 0;
  for (const char of name) hash = (hash * 31 + char.charCodeAt(0)) >>> 0;
  return (
    <span
      className="avatar"
      aria-hidden="true"
      style={{ width: size, height: size, backgroundColor: avatarVars[hash % avatarVars.length], fontSize: size * 0.43 }}
    >
      {group ? <Icon name="users" size={Math.round(size * 0.53)} /> : [...name.trim()][0] ?? "?"}
    </span>
  );
}

export function preferredScrollBehavior(): ScrollBehavior {
  return typeof window !== "undefined" && window.matchMedia?.("(prefers-reduced-motion: reduce)")?.matches
    ? "auto"
    : "smooth";
}

export function useMediaQuery(query: string): boolean {
  const [matches, setMatches] = useState(() => {
    if (typeof window === "undefined" || typeof window.matchMedia !== "function") return false;
    return window.matchMedia(query).matches;
  });
  useEffect(() => {
    if (typeof window === "undefined" || typeof window.matchMedia !== "function") return;
    const mql = window.matchMedia(query);
    setMatches(mql.matches);
    const onChange = (e: MediaQueryListEvent) => setMatches(e.matches);
    mql.addEventListener?.("change", onChange);
    return () => mql.removeEventListener?.("change", onChange);
  }, [query]);
  return matches;
}

export function Switch({
  label,
  description,
  checked,
  disabled = false,
  onChange,
  className = "",
}: {
  label: React.ReactNode;
  description?: React.ReactNode;
  checked: boolean;
  disabled?: boolean;
  onChange: (checked: boolean) => void;
  className?: string;
}) {
  const id = useId();
  const labelId = `${id}-label`;
  const descId = `${id}-desc`;
  return (
    <label htmlFor={id} className={`switch-row ${className}`.trim()} data-disabled={disabled}>
      <span className="min-w-0 flex-1">
        <span id={labelId} className="block text-[0.875rem] font-medium text-ink">
          {label}
        </span>
        {description && (
          <span id={descId} className="mt-0.5 block text-[0.75rem] leading-5 text-muted">
            {description}
          </span>
        )}
      </span>
      <span className="switch-wrap">
        <input
          id={id}
          type="checkbox"
          role="switch"
          className="switch-input"
          aria-labelledby={labelId}
          aria-describedby={description ? descId : undefined}
          checked={checked}
          disabled={disabled}
          onChange={(e) => onChange(e.target.checked)}
        />
        <span className="switch-track" aria-hidden="true">
          <span className="switch-thumb" />
        </span>
      </span>
    </label>
  );
}

export function BackButton({ always = false }: { always?: boolean }) {
  const { setView } = useStore();
  return (
    <button
      type="button"
      className={"icon-button " + (always ? "" : "mobile-back")}
      aria-label="返回会话列表"
      onClick={() => setView(null)}
    >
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

// H3: 统一全局模态挂起上下文，确保历史同步弹窗打开时自动挂起全应用内任意 Modal/Drawer/ConfirmDialog，全场严格单开并恢复焦点
const ModalSuspendContext = React.createContext<boolean>(false);

export function useModalSuspended() {
  return React.useContext(ModalSuspendContext);
}

interface ParentModalHandle {
  suspendBeforeChildOpen: () => void;
  releaseAfterChildClose: () => void;
}
// P0-4: 父子 Modal 同步单栈协调上下文（即使子 ConfirmDialog 通过 Portal 挂载到 body，也能在子 showModal 前同步挂起父 Modal 并捕获原焦点）
const ParentModalContext = React.createContext<ParentModalHandle | null>(null);

export function ModalSuspendProvider({
  suspended,
  children,
}: {
  suspended: boolean;
  children: React.ReactNode;
}) {
  return <ModalSuspendContext.Provider value={suspended}>{children}</ModalSuspendContext.Provider>;
}

interface ModalProps {
  title: string;
  onClose: () => void;
  children: React.ReactNode;
  footer?: React.ReactNode;
  width?: number;
  drawer?: boolean;
  dismissible?: boolean;
  dirty?: boolean;
  suspended?: boolean;
  ariaDescribedBy?: string;
  /** 仅 HistorySyncModal 自身使用，豁免全局历史同步挂起 */
  ignoreGlobalSuspend?: boolean;
  backPriority?: BackPriority;
}

export function Modal({
  title,
  onClose,
  children,
  footer,
  width = 480,
  drawer = false,
  dismissible = true,
  dirty = false,
  suspended = false,
  ariaDescribedBy,
  ignoreGlobalSuspend = false,
  backPriority,
}: ModalProps) {
  const globallySuspended = useModalSuspended();
  const parentModal = React.useContext(ParentModalContext);
  const parentModalRef = useRef<ParentModalHandle | null>(parentModal);
  parentModalRef.current = parentModal;
  const [childModalCount, setChildModalCount] = useState(0);
  const childModalCountRef = useRef(0);
  const isMountedRef = useRef(true);
  const effectiveSuspended = suspended || childModalCount > 0 || (!ignoreGlobalSuspend && globallySuspended);
  const ref = useRef<HTMLDialogElement>(null);
  const sheetRef = useRef<HTMLDivElement>(null);
  const backdropPress = useRef(false);
  const swipeStartY = useRef<number | null>(null);
  const mountTriggerRef = useRef<HTMLElement | null>(null);
  const suspendedFocusRef = useRef<HTMLElement | null>(null);
  const wasSuspendedRef = useRef(false);
  const [dragOffset, setDragOffset] = useState(0);
  const [confirmDiscard, setConfirmDiscard] = useState(false);
  const titleId = useId();
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;

  const modalHandle = useMemo<ParentModalHandle>(() => ({
    suspendBeforeChildOpen: () => {
      childModalCountRef.current += 1;
      const dialog = ref.current;
      if (dialog) {
        if (document.activeElement instanceof HTMLElement && dialog.contains(document.activeElement)) {
          suspendedFocusRef.current = document.activeElement;
        }
        wasSuspendedRef.current = true;
        if (typeof dialog.showModal === "function" && typeof dialog.close === "function" && dialog.open) {
          dialog.close();
        } else {
          dialog.removeAttribute("open");
        }
        dialog.hidden = true;
      }
      if (isMountedRef.current) {
        setChildModalCount((c) => c + 1);
      }
    },
    releaseAfterChildClose: () => {
      childModalCountRef.current = Math.max(0, childModalCountRef.current - 1);
      if (isMountedRef.current) {
        setChildModalCount((c) => Math.max(0, c - 1));
      }
    },
  }), []);

  useLayoutEffect(() => {
    isMountedRef.current = true;
    mountTriggerRef.current = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    return () => {
      isMountedRef.current = false;
      if (parentModalRef.current) return;
      const target = mountTriggerRef.current;
      if (target && target.isConnected) {
        target.focus({ preventScroll: true });
      }
    };
  }, []);

  function requestClose() {
    if (!dismissible) return;
    if (dirty && !confirmDiscard) {
      setConfirmDiscard(true);
      return;
    }
    onCloseRef.current();
  }

  useBackHandler(!effectiveSuspended, () => {
    if (confirmDiscard) setConfirmDiscard(false);
    else requestClose();
  }, {
    priority: backPriority ?? (drawer ? BACK_PRIORITY.DRAWER : BACK_PRIORITY.MODAL),
    dismissible,
  });

  // 根据 effectiveSuspended 切换单栈打开/挂起态，保留组件草稿与焦点并在恢复时精准归位，确保顶层任意时刻仅存在一个打开的模态对话框。
  useLayoutEffect(() => {
    const dialog = ref.current;
    if (!dialog) return;
    const hasNativeModal = typeof dialog.showModal === "function";
    const shouldSuspend = effectiveSuspended || childModalCountRef.current > 0;
    if (shouldSuspend) {
      if (document.activeElement instanceof HTMLElement && dialog.contains(document.activeElement)) {
        suspendedFocusRef.current = document.activeElement;
      }
      wasSuspendedRef.current = true;
      if (hasNativeModal && typeof dialog.close === "function" && dialog.open) {
        dialog.close();
      } else {
        dialog.removeAttribute("open");
      }
      dialog.hidden = true;
      return;
    }
    const parent = parentModalRef.current;
    let notifiedParent = false;
    if (parent) {
      parent.suspendBeforeChildOpen();
      notifiedParent = true;
    }
    dialog.hidden = false;
    if (hasNativeModal) {
      if (!dialog.open) dialog.showModal();
    } else {
      dialog.setAttribute("open", "");
    }
    const resumeTarget = wasSuspendedRef.current ? suspendedFocusRef.current : null;
    wasSuspendedRef.current = false;
    suspendedFocusRef.current = null;
    if (resumeTarget && resumeTarget.isConnected && dialog.contains(resumeTarget)) {
      resumeTarget.focus({ preventScroll: true });
    } else {
      // P0-3: 若对话框声明了显式安全默认焦点（如破坏性 ConfirmDialog 的取消按钮），优先聚焦它而非输入框
      const defaultBtn = dialog.querySelector<HTMLElement>("[data-default-focus]:not(:disabled)");
      if (defaultBtn) {
        defaultBtn.focus({ preventScroll: true });
      } else {
        const first = dialog.querySelector<HTMLElement>("input:not(:disabled):not([type=checkbox]),textarea:not(:disabled)");
        if (first && !window.matchMedia?.("(pointer: coarse)").matches
            && first.getBoundingClientRect().bottom <= dialog.getBoundingClientRect().bottom) {
          first.focus({ preventScroll: true });
        } else if (!hasNativeModal) {
          dialog.querySelector("button")?.focus();
        }
      }
    }
    return () => {
      if (document.activeElement instanceof HTMLElement && dialog.contains(document.activeElement)) {
        suspendedFocusRef.current = document.activeElement;
      }
      if (hasNativeModal && typeof dialog.close === "function" && dialog.open) {
        dialog.close();
      } else {
        dialog.removeAttribute("open");
      }
      if (notifiedParent) {
        parent!.releaseAfterChildClose();
      }
    };
  }, [effectiveSuspended]);

  function onHeaderTouchStart(event: React.TouchEvent) {
    const isCompactViewport = typeof window !== "undefined" && Boolean(window.matchMedia?.("(max-width: 767.98px)").matches);
    if ((drawer && !isCompactViewport) || !dismissible || event.touches.length !== 1) return;
    swipeStartY.current = event.touches[0].clientY;
  }
  function onHeaderTouchMove(event: React.TouchEvent) {
    if (swipeStartY.current === null || event.touches.length !== 1) return;
    const dy = Math.max(0, event.touches[0].clientY - swipeStartY.current);
    setDragOffset(dy);
  }
  function onHeaderTouchEnd() {
    if (swipeStartY.current === null) return;
    const dy = dragOffset;
    swipeStartY.current = null;
    setDragOffset(0);
    if (dy > 92) requestClose();
  }

  return (
    <dialog
      className={drawer ? "overlay drawer" : "overlay"}
      ref={ref}
      hidden={effectiveSuspended}
      aria-labelledby={titleId}
      aria-describedby={ariaDescribedBy}
      onCancel={(event) => {
        event.preventDefault();
        event.stopPropagation();
        requestClose();
      }}
      onKeyDown={(event) => {
        const isCmdDot = (event.metaKey || event.ctrlKey) && event.key === ".";
        if (isCmdDot) {
          event.preventDefault();
          event.stopPropagation();
          requestClose();
          return;
        }
        if (event.key !== "Escape" || typeof event.currentTarget.showModal === "function") return;
        event.preventDefault();
        event.stopPropagation();
        requestClose();
      }}
      onPointerDown={(event) => { backdropPress.current = event.target === event.currentTarget; }}
      onClick={(event) => {
        if (backdropPress.current && dismissible && event.target === event.currentTarget) requestClose();
        backdropPress.current = false;
      }}
    >
      <div
        ref={sheetRef}
        className="sheet"
        style={{
          maxWidth: width,
          ...(dragOffset > 0 ? { transform: `translateY(${dragOffset}px)`, transition: "none" } : undefined),
        }}
      >
        <div
          className="sheet-grabber"
          aria-hidden="true"
          onTouchStart={onHeaderTouchStart}
          onTouchMove={onHeaderTouchMove}
          onTouchEnd={onHeaderTouchEnd}
        />
        <header
          className="sheet-heading"
          onTouchStart={onHeaderTouchStart}
          onTouchMove={onHeaderTouchMove}
          onTouchEnd={onHeaderTouchEnd}
        >
          <h2 id={titleId}>{title}</h2>
          <button type="button" className="icon-button" aria-label="关闭" disabled={!dismissible} onClick={requestClose}>
            <Icon name="x" />
          </button>
        </header>
        {confirmDiscard && (
          <div className="notice mx-5 mt-3 flex flex-wrap items-center justify-between gap-2" role="alert">
            <span>有未保存的输入，确定放弃并关闭吗？</span>
            <div className="flex gap-2">
              <button type="button" className="button secondary min-h-8 px-3 py-1 text-xs" onClick={() => setConfirmDiscard(false)}>
                继续编辑
              </button>
              <button type="button" className="button destructive min-h-8 px-3 py-1 text-xs" onClick={() => onCloseRef.current()}>
                放弃并关闭
              </button>
            </div>
          </div>
        )}
        <ParentModalContext.Provider value={modalHandle}>
          {drawer ? children : <div className="sheet-body">{children}</div>}
          {!drawer && footer && <footer className="sheet-footer">{footer}</footer>}
        </ParentModalContext.Provider>
      </div>
      {!effectiveSuspended && <Toasts inDialog />}
    </dialog>
  );
}

export function DiscardPartialDialog({ msgId, onClose }: { msgId: string; onClose: () => void }) {
  const { clearPartial, toast } = useStore();
  return (
    <ConfirmDialog
      title="放弃这条未完成的密文分片？"
      description={`放弃后将清理已收到的分片缓存（${msgId}），如需接收该消息请让发送方重新发送。`}
      action="确认放弃"
      onConfirm={async () => {
        await clearPartial(msgId);
        toast?.(`已放弃未完成分片 ${msgId}`, "success");
      }}
      onClose={onClose}
    />
  );
}

export function ConfirmDialog({
  title,
  description,
  action,
  onConfirm,
  onClose,
  passphraseLabel,
  passphrasePlaceholder,
  checkboxLabel,
  checkboxChecked = false,
  onCheckboxChange,
  confirmDisabled = false,
  children,
  suspended = false,
}: {
  title: string;
  description: string;
  action: string;
  onConfirm: (passphrase?: string) => Promise<void>;
  onClose: () => void;
  passphraseLabel?: string;
  passphrasePlaceholder?: string;
  checkboxLabel?: string;
  checkboxChecked?: boolean;
  onCheckboxChange?: (checked: boolean) => void;
  confirmDisabled?: boolean;
  children?: React.ReactNode;
  suspended?: boolean;
}) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [passphrase, setPassphrase] = useState("");
  const descId = useId();
  const requiresPassphrase = Boolean(passphraseLabel);

  async function confirm() {
    if (busy || confirmDisabled || (requiresPassphrase && !passphrase)) return;
    setBusy(true);
    setError("");
    try {
      await onConfirm(requiresPassphrase ? passphrase : undefined);
      setPassphrase("");
      onClose();
    } catch (err) {
      setError(String(err).replace(/^Error:\s*/, ""));
      setBusy(false);
    }
  }
  const dialog = (
    <Modal title={title} ariaDescribedBy={descId} onClose={onClose} dismissible={!busy} suspended={suspended} width={412}>
      <p id={descId} className="text-[0.875rem] leading-6 text-body">{description}</p>
      {children}
      {checkboxLabel && onCheckboxChange && (
        <label className="confirm-checkbox-row mt-3 flex cursor-pointer items-center gap-2.5 text-[0.8125rem] text-ink">
          <input
            type="checkbox"
            checked={checkboxChecked}
            disabled={busy}
            onChange={(event) => onCheckboxChange(event.target.checked)}
          />
          <span>{checkboxLabel}</span>
        </label>
      )}
      {passphraseLabel && (
        <div className="mt-3">
          <Field label={passphraseLabel}>
            <input
              type="password"
              autoComplete="current-password"
              className={inputCls}
              placeholder={passphrasePlaceholder}
              readOnly={busy}
              value={passphrase}
              onChange={(event) => {
                setPassphrase(event.target.value);
                if (error) setError("");
              }}
              onKeyDown={(event) => {
                // H2：破坏性确认框严禁在口令输入中按 Enter 隐式提交
                if (event.key === "Enter") {
                  event.preventDefault();
                }
              }}
            />
          </Field>
        </div>
      )}
      {error && <p className="error mt-3" role="alert">{error}</p>}
      <div className="button-row mt-5">
        <button type="button" className="button secondary" data-default-focus="true" onClick={onClose} disabled={busy}>取消</button>
        <button
          type="button"
          className="button destructive"
          onClick={confirm}
          disabled={busy || confirmDisabled || (requiresPassphrase && !passphrase)}
        >
          {busy && <Spinner />}
          {busy ? "处理中…" : action}
        </button>
      </div>
    </Modal>
  );
  return typeof document !== "undefined" ? createPortal(dialog, document.body) : dialog;
}

export interface ContextMenuItem {
  id: string;
  label: string;
  icon?: string;
  destructive?: boolean;
  disabled?: boolean;
  separatorBefore?: boolean;
  onSelect: () => void;
}

export function ContextMenu({
  x,
  y,
  items,
  label,
  onClose,
  anchorEl,
  toggleTrigger = false,
  alignAbove = false,
}: {
  x: number;
  y: number;
  items: ContextMenuItem[];
  label: string;
  onClose: () => void;
  anchorEl?: HTMLElement | null;
  toggleTrigger?: boolean;
  alignAbove?: boolean;
}) {
  const menuRef = useRef<HTMLDivElement>(null);
  const triggerRef = useRef<HTMLElement | null>(null);
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;
  const anchorElRef = useRef<HTMLElement | null>(anchorEl ?? null);
  anchorElRef.current = anchorEl ?? null;
  const [pos, setPos] = useState({ left: x, top: y });
  const firstEnabledIdx = items.findIndex((item) => !item.disabled);
  const [activeIndex, setActiveIndex] = useState(() => (firstEnabledIdx >= 0 ? firstEnabledIdx : 0));

  const closeMenu = React.useCallback((restoreFocus: boolean) => {
    onCloseRef.current();
    if (restoreFocus) {
      const target = triggerRef.current;
      if (target && target.isConnected) {
        target.focus({ preventScroll: true });
      }
    }
  }, []);

  useLayoutEffect(() => {
    if (!triggerRef.current) {
      const active = document.activeElement instanceof HTMLElement && document.activeElement !== document.body
        ? document.activeElement
        : null;
      triggerRef.current = anchorElRef.current ?? active;
    }
    const el = menuRef.current;
    if (!el) return;
    const rect = el.getBoundingClientRect();
    const vw = window.innerWidth || 1024;
    const vh = window.innerHeight || 768;
    const desiredTop = alignAbove ? y - rect.height - 6 : y;
    setPos({
      left: Math.max(8, Math.min(x, vw - rect.width - 8)),
      top: Math.max(8, Math.min(desiredTop, vh - rect.height - 8)),
    });
    const firstBtn = el.querySelector<HTMLButtonElement>('[role="menuitem"]:not(:disabled)');
    firstBtn?.focus({ preventScroll: true });
  }, [x, y, alignAbove]);

  useEffect(() => {
    const enabledIndices = items
      .map((item, idx) => (item.disabled ? -1 : idx))
      .filter((idx) => idx >= 0);

    const focusItemAt = (itemIdx: number) => {
      setActiveIndex(itemIdx);
      const btn = menuRef.current?.querySelector<HTMLButtonElement>(`[data-menu-idx="${itemIdx}"]`);
      btn?.focus({ preventScroll: true });
    };

    const onPointerDown = (event: PointerEvent) => {
      const target = event.target as Node | null;
      if (toggleTrigger && anchorElRef.current && target && anchorElRef.current.contains(target)) {
        return;
      }
      if (menuRef.current && (!target || !menuRef.current.contains(target))) {
        closeMenu(false);
      }
    };
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape" || ((event.metaKey || event.ctrlKey) && event.key === ".")) {
        event.preventDefault();
        event.stopPropagation();
        closeMenu(true);
        return;
      }
      if (event.key === "Tab") {
        event.preventDefault();
        event.stopPropagation();
        closeMenu(true);
        return;
      }
      if (!enabledIndices.length) return;
      const curPos = enabledIndices.indexOf(activeIndex);
      if (event.key === "ArrowDown") {
        event.preventDefault();
        const nextIdx = enabledIndices[(curPos + 1) % enabledIndices.length];
        focusItemAt(nextIdx);
      } else if (event.key === "ArrowUp") {
        event.preventDefault();
        const prevIdx = enabledIndices[(curPos - 1 + enabledIndices.length) % enabledIndices.length];
        focusItemAt(prevIdx);
      } else if (event.key === "Home") {
        event.preventDefault();
        focusItemAt(enabledIndices[0]);
      } else if (event.key === "End") {
        event.preventDefault();
        focusItemAt(enabledIndices[enabledIndices.length - 1]);
      }
    };
    const onViewportChange = () => closeMenu(false);
    document.addEventListener("pointerdown", onPointerDown);
    window.addEventListener("keydown", onKeyDown, true);
    window.addEventListener("scroll", onViewportChange, true);
    window.addEventListener("resize", onViewportChange);
    return () => {
      document.removeEventListener("pointerdown", onPointerDown);
      window.removeEventListener("keydown", onKeyDown, true);
      window.removeEventListener("scroll", onViewportChange, true);
      window.removeEventListener("resize", onViewportChange);
    };
  }, [activeIndex, closeMenu, items, toggleTrigger]);

  const menu = (
    <div
      ref={menuRef}
      className="context-menu"
      role="menu"
      aria-label={label}
      style={{ left: pos.left, top: pos.top }}
    >
      {items.map((item, idx) => (
        <React.Fragment key={item.id}>
          {item.separatorBefore && <div className="context-menu-sep" role="separator" />}
          <button
            type="button"
            role="menuitem"
            data-menu-idx={idx}
            tabIndex={!item.disabled && idx === activeIndex ? 0 : -1}
            className="context-menu-item"
            data-destructive={item.destructive ? "true" : undefined}
            disabled={item.disabled}
            onFocus={() => { if (!item.disabled) setActiveIndex(idx); }}
            onClick={() => {
              const target = triggerRef.current;
              onCloseRef.current();
              item.onSelect();
              if (
                target &&
                target.isConnected &&
                (!document.activeElement || document.activeElement === document.body)
              ) {
                target.focus({ preventScroll: true });
              }
            }}
          >
            {item.icon && <Icon name={item.icon} size={15} />}
            <span>{item.label}</span>
          </button>
        </React.Fragment>
      ))}
    </div>
  );

  return typeof document !== "undefined" ? createPortal(menu, document.body) : menu;
}

interface ToastQueueValue {
  retainedErrors: Toast[];
  dismissedIds: Set<number>;
  dismissToast: (id: number) => void;
  pauseErrorTimer: (id: number) => void;
  resumeErrorTimer: (id: number) => void;
  chatDockHost: HTMLElement | null;
  registerChatDockHost: (el: HTMLElement | null) => () => void;
}

const ToastQueueContext = React.createContext<ToastQueueValue | null>(null);
const COMPACT_TOAST_DOCK_QUERY = "(max-width: 767.98px)";

function useToastQueueState(): ToastQueueValue {
  const store = useStore();
  const toasts = store?.toasts ?? [];
  const unlocked = store?.unlocked;
  const [chatDockHost, setChatDockHost] = useState<HTMLElement | null>(null);
  const [dismissedIds, setDismissedIds] = useState<Set<number>>(() => new Set());
  const [retainedErrors, setRetainedErrors] = useState<Toast[]>(() =>
    toasts.filter((t) => t.kind === "error").slice(-8),
  );
  const pausedErrorRef = useRef<Set<number>>(new Set());
  const errorTimersRef = useRef<Map<number, number>>(new Map());
  const dismissedIdsRef = useRef<Set<number>>(dismissedIds);
  dismissedIdsRef.current = dismissedIds;
  const prevUnlockedRef = useRef(unlocked);

  // 锁定时（unlocked 从 true -> false）立刻清零所有残留报错 Toast，避免锁屏泄露任何前态文案
  useEffect(() => {
    if (prevUnlockedRef.current === true && unlocked === false) {
      for (const t of errorTimersRef.current.values()) window.clearTimeout(t);
      errorTimersRef.current.clear();
      pausedErrorRef.current.clear();
      setRetainedErrors([]);
      setDismissedIds(new Set());
    }
    prevUnlockedRef.current = unlocked;
  }, [unlocked]);

  useEffect(() => {
    const newErrors = toasts.filter((t) => t.kind === "error" && !dismissedIdsRef.current.has(t.id));
    if (!newErrors.length) return;
    setRetainedErrors((prev) => {
      const existing = new Set(prev.map((x) => x.id));
      const merged = [...prev];
      for (const err of newErrors) {
        if (!existing.has(err.id)) merged.push(err);
      }
      return merged.slice(-8);
    });
    for (const err of newErrors) {
      if (errorTimersRef.current.has(err.id)) continue;
      const timer = window.setTimeout(() => {
        errorTimersRef.current.delete(err.id);
        if (!pausedErrorRef.current.has(err.id)) {
          setRetainedErrors((prev) => prev.filter((x) => x.id !== err.id));
        }
      }, 6000);
      errorTimersRef.current.set(err.id, timer);
    }
  }, [toasts]);

  useEffect(() => {
    return () => {
      for (const t of errorTimersRef.current.values()) window.clearTimeout(t);
      errorTimersRef.current.clear();
    };
  }, []);

  const dismissToast = useCallback((id: number) => {
    const timer = errorTimersRef.current.get(id);
    if (timer) {
      window.clearTimeout(timer);
      errorTimersRef.current.delete(id);
    }
    pausedErrorRef.current.delete(id);
    setRetainedErrors((prev) => prev.filter((x) => x.id !== id));
    setDismissedIds((prev) => {
      if (prev.has(id)) return prev;
      const next = new Set(prev);
      next.add(id);
      return next;
    });
  }, []);

  const pauseErrorTimer = useCallback((id: number) => {
    pausedErrorRef.current.add(id);
  }, []);

  const resumeErrorTimer = useCallback((id: number) => {
    pausedErrorRef.current.delete(id);
    if (!errorTimersRef.current.has(id)) {
      const t = window.setTimeout(() => {
        errorTimersRef.current.delete(id);
        setRetainedErrors((prev) => prev.filter((x) => x.id !== id));
      }, 2200);
      errorTimersRef.current.set(id, t);
    }
  }, []);

  const registerChatDockHost = useCallback((el: HTMLElement | null) => {
    setChatDockHost(el);
    return () => {
      setChatDockHost((prev) => (prev === el ? null : prev));
    };
  }, []);

  return useMemo(
    () => ({
      retainedErrors,
      dismissedIds,
      dismissToast,
      pauseErrorTimer,
      resumeErrorTimer,
      chatDockHost,
      registerChatDockHost,
    }),
    [retainedErrors, dismissedIds, dismissToast, pauseErrorTimer, resumeErrorTimer, chatDockHost, registerChatDockHost],
  );
}

export function ToastQueueProvider({ children }: { children: React.ReactNode }) {
  const queue = useToastQueueState();
  return <ToastQueueContext.Provider value={queue}>{children}</ToastQueueContext.Provider>;
}

// 窄屏聊天视图内嵌 Toast 停靠位：将全局提示放入文档流顶部，避免浮层盖住首条消息或压缩到输入栏。
export function ChatToastDock() {
  const queue = React.useContext(ToastQueueContext);
  const isCompact = useMediaQuery(COMPACT_TOAST_DOCK_QUERY);
  const hostRef = useRef<HTMLDivElement>(null);
  const register = queue?.registerChatDockHost;

  useLayoutEffect(() => {
    if (!isCompact || !register || !hostRef.current) return;
    return register(hostRef.current);
  }, [isCompact, register]);

  if (!queue || !isCompact) return null;
  return <div ref={hostRef} className="chat-toast-dock" data-testid="chat-toast-dock" />;
}

function ToastsView({
  inDialog,
  queue,
  placement,
}: {
  inDialog: boolean;
  queue: ToastQueueValue;
  placement: "fixed" | "chat-dock";
}) {
  const store = useStore();
  const toasts = store?.toasts ?? [];
  const unlocked = store?.unlocked;
  const initialId = useRef(inDialog ? toasts[toasts.length - 1]?.id ?? 0 : 0);
  const [expanded, setExpanded] = useState(false);
  const prevUnlockedRef = useRef(unlocked);
  const listId = useId();

  useEffect(() => {
    if (prevUnlockedRef.current === true && unlocked === false) {
      setExpanded(false);
    }
    prevUnlockedRef.current = unlocked;
  }, [unlocked]);

  const combined = new Map<number, Toast>();
  for (const t of queue.retainedErrors) {
    if (!queue.dismissedIds.has(t.id)) combined.set(t.id, t);
  }
  for (const t of toasts) {
    if (!queue.dismissedIds.has(t.id) && (t.id > initialId.current || t.kind === "error")) {
      combined.set(t.id, t);
    }
  }
  const allActive = [...combined.values()].sort((a, b) => a.id - b.id);
  const hiddenCount = Math.max(0, allActive.length - 2);
  // 窄屏停靠区按“错误优先、同类保留最新”筛选两条，避免旧错误与关闭按钮被后续普通提示挤出；
  // 桌面与弹窗保持原有按时间取末两条的顺序。
  const ordered = placement === "chat-dock"
    ? [
        ...allActive.filter((t) => t.kind === "error").sort((a, b) => b.id - a.id),
        ...allActive.filter((t) => t.kind !== "error").sort((a, b) => b.id - a.id),
      ]
    : allActive;
  const collapsedVisible = placement === "chat-dock" ? ordered.slice(0, 2) : ordered.slice(-2);
  const hiddenItems = placement === "chat-dock"
    ? ordered.slice(2)
    : ordered.slice(0, Math.max(0, ordered.length - 2));
  const minCollapsedVisibleId = collapsedVisible.length > 0
    ? Math.min(...collapsedVisible.map((t) => t.id))
    : Infinity;
  const hasHiddenNewer = hiddenItems.some((t) => t.id > minCollapsedVisibleId);
  const overflowLabel = expanded
    ? (hasHiddenNewer ? "收起其他提示" : "收起较早提示")
    : (hasHiddenNewer ? `还有 ${hiddenCount} 条其他提示` : `还有 ${hiddenCount} 条较早提示`);
  const visible = expanded ? ordered : collapsedVisible;

  useEffect(() => {
    if (hiddenCount === 0 && expanded) setExpanded(false);
  }, [expanded, hiddenCount]);

  return (
    <div
      id={listId}
      className="toasts"
      data-toast-scope={inDialog ? "dialog" : "global"}
      data-toast-placement={placement}
    >
      {visible.map((item) => (
        <div
          key={item.id}
          className="toast-item"
          data-kind={item.kind}
          role={item.kind === "error" ? "alert" : "status"}
          aria-live={item.kind === "error" ? "assertive" : "polite"}
          aria-atomic="true"
          onMouseEnter={() => {
            if (item.kind === "error") queue.pauseErrorTimer(item.id);
          }}
          onMouseLeave={() => {
            if (item.kind === "error") queue.resumeErrorTimer(item.id);
          }}
          onFocus={() => {
            if (item.kind === "error") queue.pauseErrorTimer(item.id);
          }}
          onBlur={(event) => {
            if (item.kind === "error" && !event.currentTarget.contains(event.relatedTarget as Node | null)) {
              queue.resumeErrorTimer(item.id);
            }
          }}
        >
          <Icon name={item.kind === "error" ? "alert" : item.kind === "success" ? "check" : "mail"} size={16} />
          <span className="toast-text min-w-0 flex-1">{item.text}</span>
          {item.kind === "error" && (
            <button
              type="button"
              className="toast-close"
              aria-label="关闭提示"
              onClick={() => queue.dismissToast(item.id)}
            >
              <Icon name="x" size={14} />
            </button>
          )}
        </div>
      ))}
      {hiddenCount > 0 && (
        <button
          type="button"
          className="toast-overflow-btn"
          aria-expanded={expanded}
          aria-controls={listId}
          onClick={() => setExpanded((v) => !v)}
        >
          {overflowLabel}
        </button>
      )}
    </div>
  );
}

function StandaloneToasts({ inDialog }: { inDialog: boolean }) {
  const queue = useToastQueueState();
  return <ToastsView inDialog={inDialog} queue={queue} placement="fixed" />;
}

export function Toasts({ inDialog = false }: { inDialog?: boolean }) {
  const sharedQueue = React.useContext(ToastQueueContext);
  if (sharedQueue) {
    const dockTarget = !inDialog && sharedQueue.chatDockHost?.isConnected ? sharedQueue.chatDockHost : null;
    const view = <ToastsView inDialog={inDialog} queue={sharedQueue} placement={dockTarget ? "chat-dock" : "fixed"} />;
    return dockTarget ? createPortal(view, dockTarget) : view;
  }
  return <StandaloneToasts inDialog={inDialog} />;
}

export function Field({ label, children, hint, error }: {
  label: string;
  children: React.ReactNode;
  hint?: string;
  error?: string;
}) {
  return (
    <label className="field">
      <span>{label}</span>
      {children}
      {error && <span className="error mt-1.5" role="alert">{error}</span>}
      {hint && <span className="hint">{hint}</span>}
    </label>
  );
}

export const inputCls = "input";
export const primaryBtnCls = "button primary";
export const secondaryBtnCls = "button secondary";
