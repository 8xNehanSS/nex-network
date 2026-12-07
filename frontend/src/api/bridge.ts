// Bridge to the Go backend. In the desktop app Wails exposes the bound App
// as window.go.main.App; in web mode (--web) the same methods are served as
// POST /api/<Method> with a JSON array of arguments and the run's token.

import type { Backend } from "./backend.gen";

export type * from "./backend.gen";

interface WailsRuntime {
  EventsOn(name: string, callback: (...data: unknown[]) => void): () => void;
  BrowserOpenURL(url: string): void;
}

declare global {
  interface Window {
    /** Set by web.go before the page's scripts run. */
    __NEX_WEB__?: { token: string };
    go?: { main?: { App?: Backend } };
    runtime?: WailsRuntime;
  }
}

const web = window.__NEX_WEB__;

/** True when the interface runs in a browser rather than the desktop window. */
export const isWeb = !!web;

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

async function bridge(): Promise<Backend> {
  for (let i = 0; i < 200; i++) {
    const app = window.go?.main?.App;
    if (app) return app;
    await sleep(25);
  }
  throw new Error("The NexNetwork backend did not start. Restart the application.");
}

function asError(e: unknown): Error {
  if (e instanceof Error) return e;
  if (typeof e === "string") return new Error(e);
  const msg = (e as { message?: unknown } | null)?.message;
  return new Error(typeof msg === "string" ? msg : String(e));
}

type Result<K extends keyof Backend> = Awaited<ReturnType<Backend[K]>>;

export async function call<K extends keyof Backend>(name: K, ...args: Parameters<Backend[K]>): Promise<Result<K>> {
  if (web) {
    const res = await fetch("/api/" + name, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Nex-Token": web.token },
      body: JSON.stringify(args),
    });
    if (!res.ok) throw new Error(`${name} failed: ${res.status} ${res.statusText}`);
    const body = (await res.json()) as { result?: Result<K>; error?: string };
    if (body.error) throw new Error(body.error);
    return body.result as Result<K>;
  }
  const app = await bridge();
  try {
    const fn = app[name] as (...a: Parameters<Backend[K]>) => Promise<Result<K>>;
    return await fn(...args);
  } catch (e) {
    throw asError(e);
  }
}

/** The backend's methods: api.Dashboard(120) and so on. */
export const api = new Proxy({} as Backend, {
  get:
    (_, name) =>
    (...args: unknown[]) =>
      (call as (name: string, ...args: unknown[]) => Promise<unknown>)(String(name), ...args),
});

/** Desktop notifications deliver their alert id through this event. */
export function onOpenAlert(fn: (id: number) => void): (() => void) | undefined {
  return window.runtime?.EventsOn?.("open-alert", (id) => fn(Number(id)));
}

/** Opens a link in the system browser (desktop) or a new tab (web). */
export function openURL(url: string) {
  if (window.runtime?.BrowserOpenURL) window.runtime.BrowserOpenURL(url);
  else window.open(url, "_blank", "noopener");
}
