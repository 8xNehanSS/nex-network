import { useEffect, useLayoutEffect, useRef, useState, type RefObject } from "react";

/**
 * Runs fn now and then every ms, one call at a time, while active. Calls are
 * skipped while the page is hidden. A change of kick restarts the loop with
 * an immediate call.
 */
export function usePoll(fn: () => Promise<unknown>, ms: number, active: boolean, kick?: unknown) {
  const fnRef = useRef(fn);
  useLayoutEffect(() => {
    fnRef.current = fn;
  });
  useEffect(() => {
    if (!active) return;
    let stopped = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const tick = async () => {
      if (!document.hidden) {
        try {
          await fnRef.current();
        } catch {
          // surfaced by the view
        }
      }
      if (!stopped) timer = setTimeout(tick, ms);
    };
    void tick();
    return () => {
      stopped = true;
      clearTimeout(timer);
    };
  }, [active, ms, kick]);
}

/** The element's clientWidth and clientHeight, kept current. */
export function useSize(ref: RefObject<HTMLElement | null>) {
  const [size, setSize] = useState({ width: 0, height: 0 });
  useLayoutEffect(() => {
    const el = ref.current;
    if (!el) return;
    const read = () =>
      setSize((s) => (s.width === el.clientWidth && s.height === el.clientHeight ? s : { width: el.clientWidth, height: el.clientHeight }));
    read();
    const ro = new ResizeObserver(read);
    ro.observe(el);
    return () => ro.disconnect();
  }, [ref]);
  return size;
}

/** The latest value of v, for callbacks that must not re-subscribe. */
export function useLatest<T>(v: T) {
  const r = useRef(v);
  useLayoutEffect(() => {
    r.current = v;
  });
  return r;
}
