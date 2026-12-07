// Application state shared by the shell and the views, and the actions
// that change it: navigation, capture control and the dashboard snapshot.

import { api, type CaptureOptions, type Dashboard, type Device, type Environment } from "../api/bridge";
import { errorToast, toast } from "../components/overlays";
import { createStore, useStore } from "../lib/store";

export const VIEWS = ["overview", "packets", "connections", "alerts", "rules"] as const;
export type View = (typeof VIEWS)[number];

/** The last source started, for Start again / Replay again. */
export type LastSource = { id: string; opts: CaptureOptions } | { file: string; realtime: boolean };

export interface AppState {
  /** Environment and devices have loaded; polling may start. */
  ready: boolean;
  env: Partial<Environment>;
  devices: Device[];
  view: View;
  /** Bumped on every navigation: views reload when shown, even if already shown. */
  nav: number;
  /** Trace length in seconds. */
  window: number;
  dash: Dashboard | null;
  last: LastSource | null;
  /** Bumped to open the source dialog. */
  sourceRequest: number;
  /** A display filter another view asked the packet list to show. */
  filterRequest: { expr: string; n: number } | null;
  /** An alert to select, from the overview or a notification. */
  alertRequest: { id: number; n: number } | null;
}

export const app = createStore<AppState>({
  ready: false,
  env: {},
  devices: [],
  view: "overview",
  nav: 0,
  window: 120,
  dash: null,
  last: null,
  sourceRequest: 0,
  filterRequest: null,
  alertRequest: null,
});

export const useApp = <S>(select: (s: AppState) => S) => useStore(app, select);

// ---------- navigation ----------

export function goto(view: View, opts: { alert?: number } = {}) {
  app.set((s) => ({
    view,
    nav: s.nav + 1,
    alertRequest: opts.alert ? { id: opts.alert, n: (s.alertRequest?.n ?? 0) + 1 } : s.alertRequest,
  }));
}

/** Show the packet list filtered to expr. */
export function showPackets(expr: string) {
  goto("packets");
  app.set((s) => ({ filterRequest: { expr, n: (s.filterRequest?.n ?? 0) + 1 } }));
}

export function openSource() {
  app.set((s) => ({ sourceRequest: s.sourceRequest + 1 }));
}

// ---------- capture ----------

export async function refresh() {
  const d = await api.Dashboard(app.get().window);
  app.set({ dash: d });
}

export function setWindow(seconds: number) {
  app.set({ window: seconds });
  refresh().catch(() => {});
}

/**
 * The interface on the default route first: virtual adapters such as
 * Mobile Hotspot are often listed earlier but carry nothing.
 */
export function bestLiveDevice(): Device | null {
  const ok = app.get().devices.filter((d) => d.kind !== "sim" && d.available);
  return (
    ok.find((d) => d.primary) ??
    ok.find((d) => d.kind === "npcap" && (d.addrs ?? []).length) ??
    ok.find((d) => d.kind === "raw") ??
    ok[0] ??
    null
  );
}

export async function startDevice(id: string, opts: Partial<CaptureOptions> = {}) {
  const o: CaptureOptions = { promiscuous: true, bpf: "", simAttacks: true, ...opts };
  try {
    await api.StartCapture(id, o);
    app.set({ last: { id, opts: o } });
    await refresh();
    return true;
  } catch (e) {
    errorToast(e);
    return false;
  }
}

/** Opens a capture file: by path, or through the file dialog when path is empty. */
export async function openFile(realtime = false, path = "") {
  try {
    const p = await api.OpenCaptureFile(path, realtime);
    if (!p) return false; // dialog cancelled
    app.set({ last: { file: p, realtime } });
    toast(`Opened ${p.split(/[\\/]/).pop()}`);
    await refresh();
    return true;
  } catch (e) {
    // No file dialog here (browser mode): the source dialog takes a path.
    if (!path && !app.get().env.dialogs) {
      openSource();
      return false;
    }
    errorToast(e);
    return false;
  }
}

/** Capture live on the best interface, or let the user choose when none can. */
export function startLive() {
  const dev = bestLiveDevice();
  if (dev) return startDevice(dev.id, { promiscuous: true });
  openSource();
  return Promise.resolve(false);
}

export async function stopCapture() {
  try {
    await api.StopCapture();
  } catch (e) {
    errorToast(e);
  }
  await refresh().catch(() => {});
}

export function restartLast() {
  const l = app.get().last;
  if (!l) return;
  if ("file" in l) void openFile(l.realtime, l.file);
  else void startDevice(l.id, l.opts);
}

export async function restartElevated() {
  try {
    await api.RestartElevated();
  } catch (e) {
    errorToast(e);
  }
}
