// Overview: the live trace, stat tiles and the ranked lists.

import { $, el, bits, bytes, fmtBits, fmtBytes, fmtInt, fmtCompact, fmtAgo, fmtClock, sevIcon, sevBadge } from "./util.js";
import { TraceChart, barList, columnChart, sparkline } from "./charts.js";

const history = { flows: [], hosts: [], alerts: [] };
const HIST = 40;
let trace, ctx, lastSizesKey = "", tableOpen = false, lastData, lastHintKey = "";

const openURL = (u) => (window.runtime && window.runtime.BrowserOpenURL ? window.runtime.BrowserOpenURL(u) : window.open(u, "_blank", "noopener"));

// What to say when a live capture shows less than expected (Dashboard.hint).
const HINTS = {
  "no-packets": (d) => ({
    title: `No packets yet on ${d.source}`,
    body: "This interface may not be the one carrying your traffic, for example when a VPN or a second network adapter is active. Choose another interface, or check that this one is connected.",
    actions: [["Choose another interface", () => ctx.openSource()]],
  }),
  "outbound-only": () => ({
    title: "Only outgoing traffic is visible",
    body: "Windows Firewall filters incoming packets before a raw socket receives them, so replies are missing. Install Npcap to capture both directions, or allow NexNetwork through Windows Firewall (Windows Security, Firewall & network protection, Allow an app through firewall).",
    actions: [["Get Npcap", () => openURL("https://npcap.com/#download")]],
  }),
};

export function initOverview(c) {
  ctx = c;
  trace = new TraceChart($("#trace-chart"));
  for (const b of document.querySelectorAll("#window-seg button")) {
    b.addEventListener("click", () => {
      for (const o of document.querySelectorAll("#window-seg button")) o.setAttribute("aria-pressed", String(o === b));
      ctx.state.window = +b.dataset.w;
      ctx.refresh();
    });
  }
  $("#trace-table-btn").addEventListener("click", (e) => {
    tableOpen = !tableOpen;
    e.currentTarget.setAttribute("aria-expanded", String(tableOpen));
    e.currentTarget.textContent = tableOpen ? "Hide table" : "Show as table";
    $("#trace-table").hidden = !tableOpen;
    if (lastData) renderTraceTable(lastData.timeline);
  });
  for (const b of document.querySelectorAll("[data-goto]")) b.addEventListener("click", () => ctx.goto(b.dataset.goto));
  new ResizeObserver(() => { lastSizesKey = ""; if (lastData) renderSizes(lastData); }).observe($("#sizes-chart"));

  $("#start-sim").addEventListener("click", () => ctx.startDevice("sim", { simAttacks: true }));
  $("#start-file").addEventListener("click", () => ctx.openFile());
  $("#start-live").addEventListener("click", () => ctx.startLive());
}

export function updateWelcome(env, devices) {
  const live = devices.some((d) => d.kind !== "sim" && d.available);
  $("#start-live-desc").textContent = live
    ? "Watch this computer's network interfaces as traffic happens."
    : env.npcap || env.elevated
      ? "No active network interface was found."
      : "Needs Administrator rights or Npcap. Choose this to see your options.";
}

function push(arr, v) { arr.push(v); if (arr.length > HIST) arr.shift(); }

export function renderOverview(d) {
  lastData = d;
  const empty = !d.running && d.packets === 0 && !d.source;
  $("#welcome").hidden = !empty;
  $("#overview").hidden = empty;
  if (empty) return;
  renderHint(d);

  // the readout
  const total = d.bpsIn + d.bpsOut + d.bpsLocal;
  const b = bits(total);
  $("#rate-big").textContent = b.value;
  $("#rate-unit").textContent = b.unit;
  $("#rate-sub").textContent = d.live
    ? `Throughput now, ${fmtInt(d.pps)} packets per second`
    : d.running ? `Replay throughput, ${fmtInt(d.pps)} packets per second` : `Last measured throughput, ${fmtInt(d.pps)} packets per second`;
  $("#lg-in").textContent = fmtBits(d.bpsIn);
  $("#lg-out").textContent = fmtBits(d.bpsOut);
  $("#lg-local").textContent = fmtBits(d.bpsLocal);
  $("#trace-note").textContent = d.live ? "" : "Times come from the capture file.";
  trace.update(d.timeline);
  if (tableOpen) renderTraceTable(d.timeline);

  push(history.flows, d.activeFlows);
  push(history.hosts, d.hosts);
  push(history.alerts, d.alerts.open || 0);
  renderTiles(d);

  // applications
  const tb = d.transports.reduce((a, t) => a + t.value, 0) || 1;
  $("#transport-mix").textContent = d.transports.slice(0, 3).map((t) => `${t.name} ${Math.round((t.value / tb) * 100)}%`).join(", ");
  barList($("#bars-proto"), d.protocols.map((p) => ({
    name: p.name, value: p.value, display: fmtBytes(p.value),
    tip: [p.name, [
      { value: fmtBytes(p.value), label: "bytes" },
      { value: fmtInt(p.count), label: "packets" },
      { value: `${((p.value / (d.bytes || 1)) * 100).toFixed(1)}%`, label: "of traffic" },
    ]],
  })), "No traffic decoded yet");

  renderTalkers(d);
  renderRecentAlerts(d);

  barList($("#bars-domains"), (d.topDomains || []).map((x) => ({
    name: x.name, value: x.value, display: x.value ? fmtBytes(x.value) : `${fmtInt(x.count)} lookups`,
    tip: [x.name, [
      { value: fmtBytes(x.value), label: "transferred" },
      { value: fmtInt(x.count), label: "DNS lookups" },
      { value: x.extra || "0", label: "connections" },
    ]],
  })), "No host names seen yet");

  barList($("#bars-ports"), (d.topPorts || []).map((x) => {
    const [proto, port] = x.name.split("/");
    const label = port ? `${port}/${proto.toLowerCase()}` : x.name;
    return {
      name: label, hint: x.extra || "", value: x.value, display: fmtBytes(x.value),
      tip: [label + (x.extra ? ` (${x.extra})` : ""), [
        { value: fmtBytes(x.value), label: "bytes" },
        { value: fmtInt(x.count), label: "packets" },
      ]],
    };
  }), "No ports seen yet");

  renderSizes(d);
}

function renderHint(d) {
  const make = HINTS[d.hint];
  const key = make ? `${d.hint}|${d.source}` : "";
  if (key === lastHintKey) return; // keep focus on its buttons between refreshes
  lastHintKey = key;
  $("#capture-hint").hidden = !make;
  if (!make) return;
  const h = make(d);
  $("#hint-title").textContent = h.title;
  $("#hint-body").textContent = h.body;
  $("#hint-actions").replaceChildren(...h.actions.map(([label, fn], i) =>
    el("button", { type: "button", class: `btn small${i ? " ghost" : ""}`, onclick: fn }, label)));
}

function renderSizes(d) {
  const key = (d.sizes || []).map((s) => s.value).join(",");
  if (key === lastSizesKey) return;
  lastSizesKey = key;
  columnChart($("#sizes-chart"), d.sizes || []);
}

function tile(label, value, unit, detail, spark) {
  return el("section", { class: "panel tile" },
    el("div", { class: "label" }, label),
    el("div", { class: "value" }, value, unit ? el("small", null, unit) : null),
    el("div", { class: "detail" }, detail),
    spark || null);
}

function renderTiles(d) {
  const t = d.timeline.slice(-HIST);
  const by = bytes(d.bytes);
  const est = (d.tcpStates || []).find((s) => s.name === "ESTABLISHED");
  const a = d.alerts || {};
  const sevBits = ["critical", "high", "medium"].filter((s) => a[s] > 0).map((s) =>
    el("span", { class: `sev ${s}` }, sevIcon(s), `${a[s]} ${s}`));
  $("#tiles").replaceChildren(
    tile("Packets", fmtCompact(d.packets), "", `${fmtInt(d.pps)} per second`, sparkline(t.map((p) => p.pkts))),
    tile("Data", by.value, by.unit, [el("span", null, `In ${fmtBytes(d.bytesIn)}`), el("span", null, `Out ${fmtBytes(d.bytesOut)}`)], sparkline(t.map((p) => p.in + p.out + p.local))),
    tile("Active connections", fmtInt(d.activeFlows), "", `${fmtInt(est ? est.count : 0)} established, ${fmtCompact(d.totalFlows)} seen`, sparkline(history.flows)),
    tile("Hosts", fmtInt(d.hosts), "", "unique addresses seen", sparkline(history.hosts)),
    tile("Open alerts", fmtInt(a.open || 0), "", sevBits.length ? sevBits : a.total ? `${fmtInt(a.total)} in total, all reviewed` : "nothing suspicious so far"),
    tile("Dropped", fmtInt(d.dropped), "", `${fmtInt(d.malformed)} malformed`),
  );
}

function renderTalkers(d) {
  const hosts = d.topHosts || [];
  const box = $("#talkers");
  if (!hosts.length) { box.replaceChildren(el("div", { class: "empty-note" }, "No hosts seen yet")); return; }
  const max = Math.max(...hosts.map((h) => h.sent + h.recv), 1);
  const rows = hosts.map((h) => el("tr", null,
    el("td", null, el("span", { class: "addr" }, h.addr), h.name ? el("div", { class: "host", title: h.name }, h.name) : null),
    el("td", { class: "scope" }, h.scope),
    el("td", { class: "r" }, fmtBytes(h.sent)),
    el("td", { class: "r" }, fmtBytes(h.recv)),
    el("td", { class: "r" }, fmtInt(h.flows), el("span", { class: "minibar", "aria-hidden": "true" }, el("i", { style: { width: `${((h.sent + h.recv) / max) * 100}%` } }))),
  ));
  box.replaceChildren(el("table", { class: "talkers" },
    el("thead", null, el("tr", null, el("th", null, "Host"), el("th", null, "Scope"), el("th", { class: "r" }, "Sent"), el("th", { class: "r" }, "Received"), el("th", { class: "r" }, "Connections"))),
    el("tbody", null, rows)));
}

function renderRecentAlerts(d) {
  const box = $("#recent-alerts");
  const list = d.recentAlerts || [];
  if (!list.length) {
    box.replaceChildren(el("div", { class: "empty-note" }, d.running ? "Nothing suspicious so far. Alerts appear here the moment a rule fires." : "No alerts."));
    return;
  }
  box.replaceChildren(el("ul", { class: "alert-mini" }, list.map((a) => el("li", {
    tabindex: "0", role: "button",
    onclick: () => ctx.goto("alerts", { alert: a.id }),
    onkeydown: (e) => { if (e.key === "Enter") ctx.goto("alerts", { alert: a.id }); },
  },
  el("span", { class: `sev ${a.severity}`, title: a.severity }, sevIcon(a.severity)),
  el("span", { class: "t" }, a.title),
  el("span", { class: "m" }, `${a.src}${a.dst ? " to " + a.dst : ""}, ${fmtAgo(Date.parse(a.lastSeen), d.now)}`)))));
}

function renderTraceTable(tl) {
  const rows = [...tl].reverse().map((p) => el("tr", null,
    el("td", null, fmtClock(p.t * 1000)), el("td", { class: "r" }, fmtBits(p.in)), el("td", { class: "r" }, fmtBits(p.out)),
    el("td", { class: "r" }, fmtBits(p.local)), el("td", { class: "r" }, fmtInt(p.pkts))));
  $("#trace-table").replaceChildren(el("table", { class: "data-table" },
    el("thead", null, el("tr", null, el("th", null, "Time"), el("th", { class: "r" }, "Inbound"), el("th", { class: "r" }, "Outbound"), el("th", { class: "r" }, "Local"), el("th", { class: "r" }, "Packets"))),
    el("tbody", null, rows)));
}

export { sevBadge };
