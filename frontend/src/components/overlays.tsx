// The shared tooltip and toast. Any code can show them; one instance of
// each is mounted by the app shell.

import { useLayoutEffect, useRef, useSyncExternalStore, type FocusEvent, type PointerEvent } from "react";
import { errorMessage } from "../lib/format";
import { cx } from "./ui";

function signal<T>(initial: T) {
  let value = initial;
  const listeners = new Set<() => void>();
  return {
    get: () => value,
    set(v: T) {
      value = v;
      for (const l of listeners) l();
    },
    subscribe(fn: () => void) {
      listeners.add(fn);
      return () => void listeners.delete(fn);
    },
  };
}

// ---------- tooltip ----------

/** One line of a tooltip: values lead, labels follow; key is a series colour. */
export interface TipRow {
  key?: string | null;
  value: string;
  label?: string;
}

export type Tip = [title: string, rows: TipRow[]];

const tip = signal<{ x: number; y: number; title: string; rows: TipRow[] } | null>(null);

export function showTip(x: number, y: number, title: string, rows: TipRow[]) {
  tip.set({ x, y, title, rows });
}

export function hideTip() {
  if (tip.get()) tip.set(null);
}

/** Handlers that show a mark's tooltip on hover and keyboard focus. */
export function tipHandlers(fn: () => Tip) {
  return {
    onPointerMove: (e: PointerEvent) => showTip(e.clientX, e.clientY, ...fn()),
    onPointerLeave: hideTip,
    onFocus: (e: FocusEvent<Element>) => {
      const b = e.currentTarget.getBoundingClientRect();
      showTip(b.right - 20, b.top, ...fn());
    },
    onBlur: hideTip,
  };
}

export function Tooltip() {
  const t = useSyncExternalStore(tip.subscribe, tip.get);
  const ref = useRef<HTMLDivElement>(null);
  useLayoutEffect(() => {
    const el = ref.current;
    if (!el || !t) return;
    const w = el.offsetWidth,
      h = el.offsetHeight;
    let left = t.x + 14,
      top = t.y + 14;
    if (left + w > innerWidth - 8) left = t.x - w - 14;
    if (top + h > innerHeight - 8) top = t.y - h - 14;
    el.style.left = Math.max(8, left) + "px";
    el.style.top = Math.max(8, top) + "px";
  }, [t]);
  return (
    <div
      ref={ref}
      role="tooltip"
      hidden={!t}
      className="pointer-events-none fixed z-60 max-w-[360px] min-w-[140px] rounded-ui border border-axis bg-tip px-2.5 py-2 text-md text-ink-2"
    >
      {t?.title && <div className="mb-1 text-ink-2">{t.title}</div>}
      {t?.rows.map((r, i) => (
        <div key={i} className={cx("grid items-center gap-2", r.key ? "grid-cols-[14px_auto_1fr]" : "grid-cols-[auto_1fr]")}>
          {r.key && <span className="h-0.5 rounded-[1px]" style={{ background: r.key }} />}
          <span className="font-semibold text-ink tabular-nums">{r.value}</span>
          <span className="text-ink-2">{r.label ?? ""}</span>
        </div>
      ))}
    </div>
  );
}

// ---------- toast ----------

const toastState = signal({ msg: "", kind: "", show: false });
let toastTimer: ReturnType<typeof setTimeout> | undefined;

export function toast(msg: string, kind: "" | "error" = "") {
  toastState.set({ msg, kind, show: true });
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => toastState.set({ ...toastState.get(), kind: "", show: false }), kind === "error" ? 7000 : 3800);
}

export function errorToast(e: unknown) {
  toast(errorMessage(e), "error");
}

export function Toast() {
  const t = useSyncExternalStore(toastState.subscribe, toastState.get);
  return (
    <div
      role="status"
      aria-live="polite"
      className={cx(
        "fixed bottom-10 left-1/2 z-50 max-w-[640px] -translate-x-1/2 rounded-ui border bg-toast px-3.5 py-2.5 text-ink select-text transition-[opacity,translate] duration-[180ms] ease-[ease]",
        t.show ? "pointer-events-auto translate-y-0 opacity-100" : "pointer-events-none translate-y-3 opacity-0",
        t.kind === "error" ? "border-critical" : "border-axis",
      )}
    >
      {t.msg}
    </div>
  );
}
