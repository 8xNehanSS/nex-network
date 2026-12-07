// App shell: navigation, capture control, polling and the status bar.

import { api, isWeb } from "./api.js";
import { $, $$, el, fmtInt, fmtDuration, toast, errorToast } from "./util.js";
import { initOverview, renderOverview, updateWelcome } from "./overview.js";
import * as packets from "./packets.js";
import * as conns from "./connections.js";
import * as alerts from "./alerts.js";
import * as rules from "./rules.js";
import { initSource, open as openSourceDialog } from "./source.js";

const BUFFER = 100000;
const state = { env: {}, devices: [], view: "overview", window: 120, live: false, now: 0, last: null, dash: null };

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const ctx = {
  state,
  refresh,
  goto,
  showPackets(expr) { goto("packets"); packets.showFilter(expr); },
  openSource: openSourceDialog,
  bestLiveDevice() {
    // The interface on the default route first: virtual adapters such as
    // Mobile Hotspot are often listed earlier but carry nothing.
    const ok = state.devices.filter((d) => d.kind !== "sim" && d.available);
    return ok.find((d) => d.primary) || ok.find((d) => d.kind === "npcap" && (d.addrs || []).length) || ok.find((d) => d.kind === "raw") || ok[0] || null;
  },
  startLive,
  async restartElevated() {
    try { await api.RestartElevated(); } catch (e) { errorToast(e); }
  },
  async startDevice(id, opts = {}) {
    const o = { promiscuous: true, bpf: "", simAttacks: true, ...opts };
    try {
      await api.StartCapture(id, o);
      state.last = { id, opts: o };
      await refresh();
      return true;
    } catch (e) {
      errorToast(e);
      return false;
    }
  },
  async openFile(realtime = false, path = "") {
    try {
      const p = await api.OpenCaptureFile(path, realtime);
      if (!p) return false;
      state.last = { file: p, realtime };
      toast(`Opened ${p.split(/[\\/]/).pop()}`);
      await refresh();
      return true;
    } catch (e) {
      if (!path && !state.env.dialogs) { openSourceDialog(); return false; }
      errorToast(e);
      return false;
    }
  },
};

// Capture live on the best interface, or let the user choose when none can.
function startLive() {
  const dev = ctx.bestLiveDevice();
  if (dev) return ctx.startDevice(dev.id, { promiscuous: true });
  openSourceDialog();
  return Promise.resolve(false);
}

// ---------- navigation ----------

function goto(view, opts = {}) {
  state.view = view;
  for (const b of $$(".tabs button")) b.setAttribute("aria-selected", String(b.dataset.view === view));
  for (const s of $$(".view")) s.hidden = s.id !== `view-${view}`;
  if (view === "packets") packets.poll();
  if (view === "connections") conns.poll();
  if (view === "alerts") opts.alert ? alerts.selectAlert(opts.alert) : alerts.poll();
  if (view === "rules") rules.load().catch(errorToast);
  if (view === "overview" && state.dash) renderOverview(state.dash);
}

// ---------- dashboard polling ----------

async function refresh() {
  const d = await api.Dashboard(state.window);
  state.dash = d;
  state.live = d.live;
  state.now = d.now;
  renderChrome(d);
  if (state.view === "overview") renderOverview(d);
}

function renderChrome(d) {
  const dot = $("#state-dot");
  dot.className = "state-dot" + (d.error ? " error" : d.running ? (d.live ? " live" : " replay") : "");
  $("#source-label").textContent = d.source || "Choose a source";
  $("#stop-btn").hidden = !d.running;
  $("#restart-btn").hidden = d.running || !state.last;
  $("#restart-btn").textContent = state.last && state.last.file ? "Replay again" : "Start again";
  const open = d.alerts ? d.alerts.open : 0;
  $("#nav-alerts").textContent = open ? fmtInt(open) : "";

  let status;
  if (d.error) status = "Capture stopped with an error";
  else if (d.running) status = d.live ? "Capturing" : "Replaying file";
  else if (d.finished) status = d.live ? "Stopped" : "Replay finished";
  else if (d.source) status = "Stopped";
  else status = "Idle";

  const buffered = Math.min(d.packets, BUFFER);
  const cells = [
    el("div", null, el("span", { class: `state-dot${d.running ? (d.live ? " live" : " replay") : ""}`, style: { animation: "none" } }), el("b", null, status)),
  ];
  if (d.source || d.packets) {
    cells.push(
      el("div", null, d.live ? "Elapsed" : "Capture span", el("b", null, fmtDuration(d.elapsed))),
      el("div", null, "Packets", el("b", null, fmtInt(d.packets))),
      el("div", null, "Connections", el("b", null, fmtInt(d.totalFlows))),
      el("div", { title: "Packets the capture could not keep up with" }, "Dropped", el("b", null, fmtInt(d.dropped))),
      el("div", { title: `The packet list keeps the newest ${fmtInt(BUFFER)} packets` }, "Buffer", el("b", null, `${Math.round((buffered / BUFFER) * 100)}%`)),
    );
  }
  cells.push(d.error
    ? el("div", { class: "err", title: d.error }, d.error)
    : el("div", null, state.env.elevated ? "Administrator" : "Standard user", el("b", null, `NexNetwork ${state.env.version || ""}`)));
  $("#statusbar").replaceChildren(...cells);
}

async function loop(fn, ms, when) {
  for (;;) {
    if (!document.hidden && when()) {
      try { await fn(); } catch (e) { /* surfaced by the view */ }
    }
    await sleep(ms);
  }
}

// ---------- start ----------

async function init() {
  initOverview(ctx);
  packets.initPackets(ctx);
  conns.initConnections(ctx);
  alerts.initAlerts(ctx);
  rules.initRules();
  initSource(ctx);

  for (const b of $$(".tabs button")) b.addEventListener("click", () => goto(b.dataset.view));
  $("#stop-btn").addEventListener("click", async () => { await api.StopCapture(); refresh(); });
  $("#restart-btn").addEventListener("click", () => {
    const l = state.last;
    if (!l) return;
    if (l.file) ctx.openFile(l.realtime, l.file);
    else ctx.startDevice(l.id, l.opts);
  });
  document.addEventListener("keydown", (e) => {
    if (e.ctrlKey && !e.shiftKey && !e.altKey && e.key >= "1" && e.key <= "5") {
      e.preventDefault();
      goto(["overview", "packets", "connections", "alerts", "rules"][+e.key - 1]);
    }
    if (e.ctrlKey && e.key.toLowerCase() === "f") {
      const target = { packets: "#pk-filter", connections: "#cn-search" }[state.view];
      if (target) { e.preventDefault(); $(target).focus(); $(target).select(); }
    }
  });

  try {
    [state.env, state.devices] = await Promise.all([api.GetEnvironment(), api.ListDevices()]);
  } catch (e) {
    errorToast(e);
  }
  updateWelcome(state.env, state.devices);
  if (!state.env.elevated && !state.env.npcap && localStorage.getItem("nex.banner") !== "dismissed") $("#banner").hidden = false;
  if (isWeb) $("#elevate-btn").hidden = true;
  $("#banner-close").addEventListener("click", () => { $("#banner").hidden = true; localStorage.setItem("nex.banner", "dismissed"); });
  $("#elevate-btn").addEventListener("click", ctx.restartElevated);

  // Clicking a desktop notification opens its alert.
  if (window.runtime && window.runtime.EventsOn) {
    window.runtime.EventsOn("open-alert", (id) => goto("alerts", { alert: Number(id) }));
  }

  // Restarted as administrator to capture live: carry on where the user was.
  try {
    if ((await api.TakeAutoStart()) === "live") startLive();
  } catch (e) { /* older backend: nothing to resume */ }

  loop(refresh, 1000, () => true);
  loop(packets.poll, 500, () => state.view === "packets");
  loop(conns.poll, 2000, () => state.view === "connections");
  loop(alerts.poll, 2000, () => state.view === "alerts");
}

init();
