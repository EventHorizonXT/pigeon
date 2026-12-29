import React, { useCallback, useEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { BACK_PRIORITY, useBackHandler } from "../lib/backNavigation";
import { formatFileSize } from "../lib/fileTransfer";
import { Icon, useModalSuspended } from "./common";

interface ImageLightboxProps {
  src: string;
  name: string;
  size: number;
  sha256: string;
  saving?: boolean;
  onSave: () => void | Promise<void>;
  onClose: () => void;
}

interface ViewState {
  scale: number;
  offset: { x: number; y: number };
}

const MIN_SCALE = 1;
const MAX_SCALE = 5;
const TOUCH_DBLCLICK_GUARD_MS = 450;

function clampScale(next: number): number {
  return Math.min(MAX_SCALE, Math.max(MIN_SCALE, next));
}

function clampOffset(
  x: number,
  y: number,
  scale: number,
  stageEl: HTMLDivElement | null,
): { x: number; y: number } {
  if (scale <= 1) return { x: 0, y: 0 };
  const rect = stageEl?.getBoundingClientRect();
  const baseW = rect && rect.width > 0 ? rect.width : 800;
  const baseH = rect && rect.height > 0 ? rect.height : 600;
  const maxX = Math.max(0, (scale - 1) * baseW * 0.5);
  const maxY = Math.max(0, (scale - 1) * baseH * 0.5);
  return {
    x: Math.min(maxX, Math.max(-maxX, x)),
    y: Math.min(maxY, Math.max(-maxY, y)),
  };
}

export default function ImageLightbox(props: ImageLightboxProps) {
  // 同步审批期间移除灯箱的焦点陷阱与返回键监听，关闭审批后恢复预览。
  const suspended = useModalSuspended();
  return suspended ? null : <ActiveImageLightbox {...props} />;
}

function ActiveImageLightbox({
  src,
  name,
  size,
  sha256,
  saving = false,
  onSave,
  onClose,
}: ImageLightboxProps) {
  const [view, setView] = useState<ViewState>({ scale: 1, offset: { x: 0, y: 0 } });
  const [rotation, setRotation] = useState(0);
  const dialogRef = useRef<HTMLDivElement>(null);
  const stageRef = useRef<HTMLDivElement>(null);
  const viewRef = useRef<ViewState>(view);
  viewRef.current = view;

  const pointersRef = useRef(new Map<number, { x: number; y: number }>());
  const pinchStartRef = useRef<{ dist: number; scale: number } | null>(null);
  const dragStartRef = useRef<{ x: number; y: number; ox: number; oy: number } | null>(null);
  const didDragRef = useRef(false);
  const pointerDownOnStageBackdropRef = useRef(false);
  const lastTapRef = useRef(0);
  const lastTouchZoomAtRef = useRef(0);

  useBackHandler(true, onClose, { priority: BACK_PRIORITY.LIGHTBOX });

  const applyScale = useCallback((updater: (cur: number) => number) => {
    setView((prev) => {
      const nextScale = clampScale(updater(prev.scale));
      return {
        scale: nextScale,
        offset: clampOffset(prev.offset.x, prev.offset.y, nextScale, stageRef.current),
      };
    });
  }, []);

  const resetView = useCallback(() => {
    setView({ scale: 1, offset: { x: 0, y: 0 } });
    setRotation(0);
  }, []);

  const toggleQuickZoom = useCallback(() => {
    setView((prev) => {
      const nextScale = prev.scale > 1.05 ? 1 : 2.5;
      return {
        scale: nextScale,
        offset: nextScale === 1 ? { x: 0, y: 0 } : prev.offset,
      };
    });
  }, []);

  useEffect(() => {
    const stage = stageRef.current;
    if (!stage) return;
    const onNativeWheel = (event: WheelEvent) => {
      event.preventDefault();
      const factor = event.deltaY < 0 ? 1.18 : 1 / 1.18;
      applyScale((s) => s * factor);
    };
    stage.addEventListener("wheel", onNativeWheel, { passive: false });
    return () => stage.removeEventListener("wheel", onNativeWheel);
  }, [applyScale]);

  useEffect(() => {
    const prevFocused = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    const dialog = dialogRef.current;
    dialog?.querySelector<HTMLButtonElement>("button[aria-label='关闭预览']")?.focus({ preventScroll: true });
    return () => {
      prevFocused?.focus?.({ preventScroll: true });
    };
  }, []);

  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Tab") {
        const dialog = dialogRef.current;
        if (!dialog) return;
        const focusables = Array.from(
          dialog.querySelectorAll<HTMLElement>("button:not(:disabled), [tabindex]:not([tabindex='-1'])"),
        );
        if (focusables.length === 0) return;
        const first = focusables[0];
        const last = focusables[focusables.length - 1];
        const active = document.activeElement as HTMLElement | null;
        if (event.shiftKey) {
          if (!active || active === first || !dialog.contains(active)) {
            event.preventDefault();
            last.focus();
          }
        } else if (!active || active === last || !dialog.contains(active)) {
          event.preventDefault();
          first.focus();
        }
        return;
      }
      if (event.key === "Escape" || ((event.metaKey || event.ctrlKey) && event.key === ".")) {
        event.preventDefault();
        event.stopPropagation();
        onClose();
      } else if (event.key === "+" || event.key === "=") {
        event.preventDefault();
        applyScale((s) => s + 0.5);
      } else if (event.key === "-" || event.key === "_") {
        event.preventDefault();
        applyScale((s) => s - 0.5);
      } else if (event.key === "0") {
        event.preventDefault();
        resetView();
      } else if (event.key === "r" || event.key === "R") {
        event.preventDefault();
        setRotation((r) => (r + 90) % 360);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [applyScale, onClose, resetView]);

  function pointerDistance(): number {
    const pts = [...pointersRef.current.values()];
    if (pts.length < 2) return 0;
    return Math.hypot(pts[1].x - pts[0].x, pts[1].y - pts[0].y);
  }

  function onPointerDown(event: React.PointerEvent<HTMLDivElement>) {
    if (event.button !== 0 && event.pointerType === "mouse") return;
    pointersRef.current.set(event.pointerId, { x: event.clientX, y: event.clientY });
    if (pointersRef.current.size === 1) {
      // Evaluate target BEFORE setPointerCapture retargets subsequent pointerup/click events to stage.
      pointerDownOnStageBackdropRef.current = event.target === event.currentTarget;
      didDragRef.current = false;
      const curOffset = viewRef.current.offset;
      dragStartRef.current = { x: event.clientX, y: event.clientY, ox: curOffset.x, oy: curOffset.y };
    } else if (pointersRef.current.size >= 2) {
      pointerDownOnStageBackdropRef.current = false;
      didDragRef.current = true;
      dragStartRef.current = null;
      if (pointersRef.current.size === 2) {
        pinchStartRef.current = { dist: Math.max(1, pointerDistance()), scale: viewRef.current.scale };
      }
    }
    event.currentTarget.setPointerCapture?.(event.pointerId);
  }

  function onPointerMove(event: React.PointerEvent<HTMLDivElement>) {
    if (!pointersRef.current.has(event.pointerId)) return;
    pointersRef.current.set(event.pointerId, { x: event.clientX, y: event.clientY });
    if (pointersRef.current.size === 2 && pinchStartRef.current) {
      const dist = pointerDistance();
      if (dist > 0) {
        const nextScale = clampScale(pinchStartRef.current.scale * (dist / pinchStartRef.current.dist));
        setView((prev) => ({
          scale: nextScale,
          offset: clampOffset(prev.offset.x, prev.offset.y, nextScale, stageRef.current),
        }));
      }
      return;
    }
    if (pointersRef.current.size === 1 && dragStartRef.current) {
      const dx = event.clientX - dragStartRef.current.x;
      const dy = event.clientY - dragStartRef.current.y;
      if (Math.hypot(dx, dy) > 4) {
        didDragRef.current = true;
      }
      const start = dragStartRef.current;
      setView((prev) => {
        if (prev.scale <= 1.01) return prev;
        return {
          scale: prev.scale,
          offset: clampOffset(start.ox + dx, start.oy + dy, prev.scale, stageRef.current),
        };
      });
    }
  }

  function onPointerUp(event: React.PointerEvent<HTMLDivElement>) {
    const wasSingleTap = pointersRef.current.size === 1 && !didDragRef.current;
    pointersRef.current.delete(event.pointerId);
    if (pointersRef.current.size < 2) {
      pinchStartRef.current = null;
    }
    if (pointersRef.current.size === 0) {
      dragStartRef.current = null;
      if (wasSingleTap && event.pointerType === "touch") {
        const now = Date.now();
        if (now - lastTapRef.current < 300) {
          lastTouchZoomAtRef.current = now;
          toggleQuickZoom();
          lastTapRef.current = 0;
        } else {
          lastTapRef.current = now;
        }
      }
    }
  }

  function onPointerCancel(event: React.PointerEvent<HTMLDivElement>) {
    pointersRef.current.delete(event.pointerId);
    if (pointersRef.current.size < 2) {
      pinchStartRef.current = null;
    }
    if (pointersRef.current.size === 0) {
      dragStartRef.current = null;
      didDragRef.current = false;
      pointerDownOnStageBackdropRef.current = false;
    }
  }

  function onDoubleClick() {
    if (Date.now() - lastTouchZoomAtRef.current < TOUCH_DBLCLICK_GUARD_MS) {
      return;
    }
    toggleQuickZoom();
  }

  function onStageClick(event: React.MouseEvent<HTMLDivElement>) {
    const startedOnBackdrop = pointerDownOnStageBackdropRef.current;
    pointerDownOnStageBackdropRef.current = false;
    if (didDragRef.current) {
      didDragRef.current = false;
      return;
    }
    if (startedOnBackdrop && event.target === event.currentTarget) {
      onClose();
    }
  }

  function onBackdropClick(event: React.MouseEvent<HTMLDivElement>) {
    if (event.target === event.currentTarget) {
      onClose();
    }
  }

  const pct = Math.round(view.scale * 100);
  const content = (
    <div
      ref={dialogRef}
      className="lightbox-backdrop"
      role="dialog"
      aria-modal="true"
      aria-label={name}
      onClick={onBackdropClick}
    >
      <div className="lightbox-toolbar" role="toolbar" aria-label="图片操作">
        <button
          type="button"
          className="lightbox-btn"
          aria-label="缩小"
          title="缩小 (-)"
          disabled={view.scale <= MIN_SCALE}
          onClick={() => applyScale((s) => s - 0.5)}
        >
          <span aria-hidden="true">−</span>
        </button>
        <button
          type="button"
          className="lightbox-btn lightbox-zoom-label"
          aria-label={`当前缩放 ${pct}%，重置缩放`}
          title="重置缩放和旋转 (0)"
          onClick={resetView}
        >
          {pct}%
        </button>
        <button
          type="button"
          className="lightbox-btn"
          aria-label="放大"
          title="放大 (+)"
          disabled={view.scale >= MAX_SCALE}
          onClick={() => applyScale((s) => s + 0.5)}
        >
          <span aria-hidden="true">+</span>
        </button>
        <button
          type="button"
          className="lightbox-btn"
          aria-label="旋转 90°"
          title="顺时针旋转 90° (R)"
          onClick={() => setRotation((r) => (r + 90) % 360)}
        >
          <Icon name="rotateCw" size={17} />
        </button>
        <button
          type="button"
          className="lightbox-btn"
          aria-label="关闭预览"
          title="关闭 (Esc)"
          onClick={onClose}
        >
          <Icon name="x" size={18} />
        </button>
      </div>

      <div
        ref={stageRef}
        className="lightbox-stage"
        data-zoomed={view.scale > 1.01}
        onDoubleClick={onDoubleClick}
        onPointerDown={onPointerDown}
        onPointerMove={onPointerMove}
        onPointerUp={onPointerUp}
        onPointerCancel={onPointerCancel}
        onClick={onStageClick}
      >
        <img
          src={src}
          alt={name}
          draggable={false}
          className="lightbox-img"
          style={{
            transform: `translate3d(${view.offset.x}px, ${view.offset.y}px, 0) scale(${view.scale}) rotate(${rotation}deg)`,
          }}
        />
      </div>

      <div className="lightbox-footer">
        <div className="min-w-0 flex-1">
          <div className="lightbox-title truncate text-[13px] font-medium" title={name}>{name}</div>
          <div className="lightbox-meta truncate font-mono text-[11px]">
            {formatFileSize(size)} · SHA-256 {sha256.slice(0, 16)}…
          </div>
        </div>
        <button
          type="button"
          className="button primary shrink-0"
          disabled={saving}
          onClick={() => void onSave()}
        >
          <Icon name="download" size={15} />
          {saving ? "保存中…" : "保存图片"}
        </button>
      </div>
    </div>
  );

  return typeof document !== "undefined" ? createPortal(content, document.body) : content;
}
